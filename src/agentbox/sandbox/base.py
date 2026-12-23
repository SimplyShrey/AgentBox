"""The sandbox interface: the only way tools touch the outside world.

A sandbox has one method that matters, `request(op, timeout)`, which performs
one operation (read / write / exec) in the agent's isolated environment and
returns the helper's JSON response (see sandbox/helper.py for the protocol).

Keeping the interface this small means the runner and the tools can be tested
with an in-memory fake, and a different isolation backend (gVisor, Firecracker,
a remote VM) could replace Docker without touching anything else.
"""
from abc import ABC, abstractmethod


class SandboxError(Exception):
    """The sandbox itself failed (container died, docker unavailable, ...)."""


class SandboxTimeout(SandboxError):
    """The operation did not finish within the time it was given."""


class Sandbox(ABC):
    @abstractmethod
    def start(self, timeout: float) -> None:
        """Create the sandbox within `timeout` seconds (the run's time left),
        or raise SandboxTimeout."""

    @abstractmethod
    def request(self, op: dict, timeout: float) -> dict: ...

    @abstractmethod
    def stop(self) -> str:
        """Tear the sandbox down. Returns "removed" (confirmed gone),
        "still_exists", or "unverified" (the backend could not tell)."""

    def describe(self) -> dict:
        """Facts about the isolation, recorded in the trace."""
        return {"backend": type(self).__name__}
