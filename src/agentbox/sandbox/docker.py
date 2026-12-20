"""Docker sandbox: one locked-down container per agent run.

The container is the real security boundary. The policy layer decides what
the agent is *allowed* to try; the container decides what is *possible*.
Even an allowed `python3` can only see:
  * its own workspace, bind-mounted at /workspace (nothing else from the host),
  * a read-only root filesystem and a small /tmp,
  * no network at all (--network none: only a private loopback, so the host's
    127.0.0.1:9999 and the docker bridge gateway are both unreachable).
"""
import json
import os
import subprocess

from .base import Sandbox, SandboxError, SandboxTimeout

IMAGE = os.environ.get("AGENTBOX_IMAGE", "agentbox-sandbox:1")
HELPER = "/usr/local/lib/agentbox/helper.py"
# Extra seconds the host waits beyond an operation's own timeout, so the
# helper can kill the command and report partial output first.
GRACE_SECONDS = 2.0


def _docker(args, timeout, input_bytes=None):
    try:
        return subprocess.run(
            ["docker", *args], input=input_bytes, capture_output=True, timeout=timeout
        )
    except FileNotFoundError as e:
        raise SandboxError("docker is not installed or not on PATH") from e


def image_available(image=IMAGE) -> bool:
    try:
        return _docker(["image", "inspect", image], timeout=30).returncode == 0
    except (SandboxError, subprocess.TimeoutExpired):
        return False


class DockerSandbox(Sandbox):
    def __init__(self, run_id: str, workspace: str, image: str = IMAGE,
                 memory: str = "512m", pids: int = 128, cpus: str = "1"):
        self.name = f"agentbox-{run_id}"
        self.run_id = run_id
        self.workspace = os.path.abspath(workspace)
        self.image = image
        self.memory, self.pids, self.cpus = memory, pids, cpus
        self._started = False

    def run_args(self) -> list:
        """The `docker run` arguments. Every flag is a deliberate restriction."""
        return [
            "run", "--detach", "--init",
            "--name", self.name,
            "--label", f"agentbox.run={self.run_id}",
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
            self.image, "sleep", "infinity",
        ]

    def start(self) -> None:
        p = _docker(self.run_args(), timeout=60)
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

    def stop(self) -> bool:
        removed = not self._started
        if self._started:
            try:
                removed = _docker(["rm", "-f", self.name], timeout=30).returncode == 0
            except (SandboxError, subprocess.TimeoutExpired):
                removed = False
            self._started = False
        return removed

    def describe(self) -> dict:
        return {"backend": "docker", "container": self.name, "image": self.image,
                "network": "none", "workspace_mount": "/workspace",
                "memory": self.memory, "pids_limit": self.pids}
