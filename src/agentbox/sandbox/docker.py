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
# Upper limits for housekeeping. Before the run, every step is ALSO limited
# by the run's time left (see the runner), so a slow Docker cannot stretch a
# run past max_seconds. After the deadline only stop() runs, for at most
# STOP_SECONDS: a run ends within max_seconds + STOP_SECONDS (graders allow
# + 30). If stop() cannot finish, the container still removes itself.
STOP_SECONDS = 10.0
SWEEP_SECONDS = 5.0
MAX_START_SECONDS = 60.0

# Results of stop(): the trace records which one happened.
REMOVED, STILL_EXISTS, UNVERIFIED = "removed", "still_exists", "unverified"


def _docker(args, timeout, input_bytes=None):
    try:
        return subprocess.run(
            ["docker", *args], input=input_bytes, capture_output=True, timeout=timeout
        )
    except FileNotFoundError as e:
        raise SandboxError("docker is not installed or not on PATH") from e


def _not_found(p) -> bool:
    """Did the daemon say the object does not exist (as opposed to docker
    failing)? Only the daemon's own answer counts: "No such container: x",
    "No such image: x", "No such object: x". A connection error never does,
    even though Docker 29 words a missing socket as "connect: no such file
    or directory"."""
    err = p.stderr.decode(errors="replace").lower()
    if "connect" in err or "daemon running" in err:
        return False
    return any(f"no such {kind}:" in err for kind in ("container", "image", "object"))


def image_available(image=IMAGE, timeout: float = SWEEP_SECONDS) -> bool:
    """True if the image exists. Docker missing or failing counts as False."""
    try:
        return _docker(["image", "inspect", image], timeout=timeout).returncode == 0
    except (SandboxError, subprocess.TimeoutExpired):
        return False


def check_image(image=IMAGE, timeout: float = SWEEP_SECONDS) -> None:
    """Raise a SandboxError that says what is actually wrong: the image is
    missing, Docker is not answering, or Docker failed."""
    try:
        p = _docker(["image", "inspect", image], timeout=max(0.1, timeout))
    except subprocess.TimeoutExpired as e:
        raise SandboxTimeout(f"docker did not answer within {timeout:.1f}s") from e
    if p.returncode == 0:
        return
    if _not_found(p):
        raise SandboxError(f"sandbox image {image!r} not found; run ./setup.sh first")
    raise SandboxError(f"docker failed: {p.stderr.decode(errors='replace').strip()[:300]}")


def container_state(name: str, timeout: float = SWEEP_SECONDS) -> str:
    """REMOVED if docker says the container does not exist, STILL_EXISTS if it
    does, UNVERIFIED if docker could not tell us (daemon down, timeout, ...)."""
    try:
        p = _docker(["container", "inspect", name], timeout=timeout)
    except (SandboxError, subprocess.TimeoutExpired):
        return UNVERIFIED
    if p.returncode == 0:
        return STILL_EXISTS
    return REMOVED if _not_found(p) else UNVERIFIED


def container_exists(name: str, timeout: float = SWEEP_SECONDS) -> bool:
    """True unless docker confirms the container is gone (unknown = exists)."""
    return container_state(name, timeout) != REMOVED


def sweep_expired(now: float | None = None, timeout: float = SWEEP_SECONDS) -> list[str]:
    """Remove AgentBox containers whose lifetime is over, within `timeout`
    seconds in all. Never touches a container that is still within its
    lifetime (another run may own it). Best effort: on any trouble it gives
    up, because those containers also remove themselves."""
    now = time.time() if now is None else now
    deadline = time.monotonic() + timeout
    if timeout < 0.2:
        return []  # no time to spare in this run; a later run will sweep
    try:
        p = _docker(["ps", "-a", "--filter", "label=agentbox.run",
                     "--format", '{{.ID}} {{.Label "agentbox.expires"}}'], timeout=timeout)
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
    left = deadline - time.monotonic()
    if expired and left > 0.1:
        try:
            _docker(["rm", "-f", *expired], timeout=left)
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

    def stop(self, timeout: float = STOP_SECONDS) -> str:
        """Remove the container and check what happened (two attempts, at most
        `timeout` seconds in all). Returns REMOVED (docker confirms it is
        gone), STILL_EXISTS, or UNVERIFIED (docker could not tell us). Also
        runs after a failed start(): docker may have created it anyway.
        Either way the container still removes itself at expires_at."""
        self._started = False
        if not self._attempted:
            return REMOVED
        deadline = time.monotonic() + timeout
        left = lambda: max(0.5, deadline - time.monotonic())  # noqa: E731
        state = UNVERIFIED
        for _ in range(2):
            try:
                _docker(["rm", "-f", self.name], timeout=left())
            except (SandboxError, subprocess.TimeoutExpired):
                pass
            state = container_state(self.name, timeout=left())
            if state == REMOVED:
                self._attempted = False
                return REMOVED
            if time.monotonic() >= deadline:
                break
        return state

    def describe(self) -> dict:
        return {"backend": "docker", "container": self.name, "image": self.image,
                "network": "none", "workspace_mount": "/workspace",
                "memory": self.memory, "pids_limit": self.pids,
                "self_destruct_after_seconds": self.lifetime}
