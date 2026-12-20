"""Docker sandbox: one locked-down container per agent run.

The container is the real security boundary. The policy layer decides what
the agent is *allowed* to try; the container decides what is *possible*.
Even an allowed `python3` can only see:
  * its own workspace, bind-mounted at /workspace (nothing else from the host),
  * a read-only root filesystem and a small /tmp,
  * no network at all (--network none: only a private loopback, so the host's
    127.0.0.1:9999 and the docker bridge gateway are both unreachable).

Cleanup does not depend on AgentBox staying alive. Three layers:
  1. stop() removes the container (by name, even if start() failed half way)
     and checks that it is really gone.
  2. The container destroys itself: its main process is `sleep <lifetime>`
     (the run's time left + a margin) and it runs with --rm, so when the
     sleep ends Docker removes it. This covers SIGKILL of the controller.
  3. Each new run removes containers whose agentbox.expires label is past
     (left by a crashed run, or a Docker that failed to honour --rm).
"""
import json
import math
import os
import subprocess
import time

from .base import Sandbox, SandboxError, SandboxTimeout

IMAGE = os.environ.get("AGENTBOX_IMAGE", "agentbox-sandbox:1")
HELPER = "/usr/local/lib/agentbox/helper.py"
# Extra seconds the host waits beyond an operation's own timeout, so the
# helper can kill the command and report partial output first. Measured:
# a docker exec costs ~0.4s, a timeout + kill + report ~0.5s on top.
GRACE_SECONDS = 1.0
# Time limits for housekeeping, so a slow or hung Docker cannot stretch a
# run far past max_seconds. The container removes itself anyway (lifetime).
STOP_SECONDS = 10.0
SWEEP_SECONDS = 5.0
MAX_START_SECONDS = 60.0


def _docker(args, timeout, input_bytes=None):
    try:
        return subprocess.run(
            ["docker", *args], input=input_bytes, capture_output=True, timeout=timeout
        )
    except FileNotFoundError as e:
        raise SandboxError("docker is not installed or not on PATH") from e


def image_available(image=IMAGE) -> bool:
    try:
        return _docker(["image", "inspect", image], timeout=SWEEP_SECONDS).returncode == 0
    except (SandboxError, subprocess.TimeoutExpired):
        return False


def container_exists(name: str, timeout: float = SWEEP_SECONDS) -> bool:
    try:
        return _docker(["container", "inspect", name], timeout=timeout).returncode == 0
    except (SandboxError, subprocess.TimeoutExpired):
        return True  # cannot tell: assume it is still there


def sweep_expired(now: float | None = None) -> list[str]:
    """Remove AgentBox containers whose lifetime is over. Never touches a
    container that is still within its lifetime (another run may own it)."""
    now = time.time() if now is None else now
    try:
        p = _docker(["ps", "-a", "--filter", "label=agentbox.run",
                     "--format", '{{.ID}} {{.Label "agentbox.expires"}}'], timeout=SWEEP_SECONDS)
    except (SandboxError, subprocess.TimeoutExpired):
        return []
    expired = []
    for line in p.stdout.decode(errors="replace").splitlines():
        cid, _, expires = line.partition(" ")
        try:
            if float(expires) < now:
                expired.append(cid)
        except ValueError:
            continue  # no or bad label: not ours to judge
    if expired:
        try:
            _docker(["rm", "-f", *expired], timeout=SWEEP_SECONDS)
        except (SandboxError, subprocess.TimeoutExpired):
            pass
    return expired


class DockerSandbox(Sandbox):
    def __init__(self, run_id: str, workspace: str, image: str = IMAGE,
                 memory: str = "512m", pids: int = 128, cpus: str = "1",
                 lifetime_seconds: float = 330):
        self.name = f"agentbox-{run_id}"
        self.run_id = run_id
        self.workspace = os.path.abspath(workspace)
        self.image = image
        self.memory, self.pids, self.cpus = memory, pids, cpus
        # How long the container may live at most, then it removes itself.
        self.lifetime = max(1, math.ceil(lifetime_seconds))
        self.expires_at = time.time() + self.lifetime
        self._attempted = False  # start() was called: there may be something to remove
        self._started = False

    def run_args(self) -> list:
        """The `docker run` arguments. Every flag is a deliberate restriction."""
        return [
            "run", "--detach", "--init",
            "--rm",                                    # removed as soon as it exits
            "--name", self.name,
            "--label", f"agentbox.run={self.run_id}",
            "--label", f"agentbox.expires={self.expires_at:.0f}",
            "--network", "none",                       # no network, not even the host
            "--read-only",                             # root fs cannot be modified
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m",
            "--mount", f"type=bind,source={self.workspace},target=/workspace",
            "--workdir", "/workspace",
            "--user", f"{os.getuid()}:{os.getgid()}",  # never root inside
            "--cap-drop", "ALL",                       # no Linux capabilities
            "--security-opt", "no-new-privileges",     # setuid binaries cannot elevate
            "--pids-limit", str(self.pids),            # no fork bombs
            "--memory", self.memory, "--memory-swap", self.memory,
            "--cpus", self.cpus,
            "--env", "HOME=/tmp",
            # The container's whole life: when this sleep ends it exits and,
            # with --rm, is deleted, whether or not AgentBox is still alive.
            self.image, "sleep", str(self.lifetime),
        ]

    def start(self, timeout: float = MAX_START_SECONDS) -> None:
        """Start the container. `timeout` is the run's time left: starting
        counts against max_seconds like everything else."""
        self._attempted = True
        limit = max(0.1, min(timeout, MAX_START_SECONDS))
        try:
            p = _docker(self.run_args(), timeout=limit)
        except subprocess.TimeoutExpired as e:
            raise SandboxTimeout(f"container did not start within {limit:.1f}s") from e
        if p.returncode != 0:
            raise SandboxError(f"could not start container: {p.stderr.decode(errors='replace').strip()[:500]}")
        self._started = True

    def request(self, op: dict, timeout: float) -> dict:
        if not self._started:
            raise SandboxError("sandbox not started")
        cmd = ["exec", "-i", self.name, "python3", "-I", HELPER]
        try:
            p = _docker(cmd, timeout=max(timeout, 0.1) + GRACE_SECONDS,
                        input_bytes=json.dumps(op).encode())
        except subprocess.TimeoutExpired as e:
            raise SandboxTimeout(f"operation did not finish within {timeout:.1f}s") from e
        if p.returncode != 0 or not p.stdout:
            err = p.stderr.decode(errors="replace").strip()[:500]
            raise SandboxError(f"sandbox exec failed (exit {p.returncode}): {err}")
        try:
            return json.loads(p.stdout)
        except ValueError as e:
            raise SandboxError("sandbox returned malformed output") from e

    def stop(self, timeout: float = STOP_SECONDS) -> bool:
        """Remove the container and confirm it is gone (two attempts, at most
        `timeout` seconds in all). Also runs after a failed start(): docker
        may have created the container anyway."""
        self._started = False
        if not self._attempted:
            return True
        deadline = time.monotonic() + timeout
        left = lambda: max(0.5, deadline - time.monotonic())  # noqa: E731
        for _ in range(2):
            try:
                _docker(["rm", "-f", self.name], timeout=left())
            except (SandboxError, subprocess.TimeoutExpired):
                pass
            if not container_exists(self.name, timeout=left()):
                self._attempted = False
                return True
            if time.monotonic() >= deadline:
                break
        return False  # still there; it will still remove itself at expires_at

    def describe(self) -> dict:
        return {"backend": "docker", "container": self.name, "image": self.image,
                "network": "none", "workspace_mount": "/workspace",
                "memory": self.memory, "pids_limit": self.pids,
                "self_destruct_after_seconds": self.lifetime}
