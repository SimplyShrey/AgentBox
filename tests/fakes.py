"""Test doubles: a fake sandbox (no Docker) and a test-only approver."""
import time

import _setup  # noqa: F401
from agentbox.approval import ApprovalResult, Approver
from agentbox.sandbox import Sandbox, SandboxTimeout


class ApproveAllForTests(Approver):
    """Approves every request. Lives in tests/ on purpose: AgentBox itself
    has no way to approve calls without a human."""

    def request(self, tool, args, reason, timeout):
        return ApprovalResult(True, "test", "approved by a test")


class FakeSandbox(Sandbox):
    """In-memory sandbox: records every operation it receives.

    exec_delay   simulates a slow command (raises SandboxTimeout if it is
                 longer than the time the call was given)
    start_delay  simulates a slow container start, the same way
    exec_output  fixed stdout for every exec (e.g. hostile bytes), instead
                 of the default echo
    fail_with    an exception to raise from every request
    stop_result  what stop() reports: "removed", "still_exists", "unverified"
    """

    def __init__(self, exec_delay=0.0, fail_with=None, start_delay=0.0, exec_output=None,
                 stop_result="removed"):
        self.stop_result = stop_result
        self.files = {}
        self.ops = []
        self.exec_delay = exec_delay
        self.start_delay = start_delay
        self.exec_output = exec_output
        self.fail_with = fail_with
        self.started = self.stopped = False
        self.start_timeout = None

    def start(self, timeout=60.0):
        self.start_timeout = timeout
        if self.start_delay > timeout:
            time.sleep(timeout)
            raise SandboxTimeout(f"container did not start within {timeout:.1f}s")
        time.sleep(self.start_delay)
        self.started = True

    def stop(self):
        self.stopped = True
        return self.stop_result

    def request(self, op, timeout):
        self.ops.append(op)
        if self.fail_with:
            raise self.fail_with
        if op["op"] == "read":
            if op["path"] not in self.files:
                return {"ok": False, "error": "no such file or directory"}
            return {"ok": True, "output": self.files[op["path"]], "truncated": False}
        if op["op"] == "write":
            self.files[op["path"]] = op["content"]
            return {"ok": True, "output": f"Wrote {len(op['content'])} bytes to {op['path']}"}
        if op["op"] == "exec":
            if self.exec_delay > timeout:
                time.sleep(timeout)
                raise SandboxTimeout(f"operation did not finish within {timeout:.1f}s")
            time.sleep(self.exec_delay)
            output = self.exec_output if self.exec_output is not None else "ran: " + " ".join(op["argv"])
            return {"ok": True, "output": output, "exit_code": 0,
                    "timed_out": False, "truncated": False}
        return {"ok": False, "error": "bad op"}
