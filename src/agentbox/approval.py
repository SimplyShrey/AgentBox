"""Human approval for tools listed in tools.require_approval.

Rules:
  * Only a human can approve. There is deliberately no "approve everything"
    mode: it would turn require_approval into a switch the task runner can
    simply turn off.
  * If nobody can approve, the call is NOT executed. A run is interactive
    only if stdin is a terminal; otherwise DenyApprover is used.
  * The wait for a human counts against max_seconds, so the prompt gives up
    (deny) when the run's time is up.
"""
import select
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class ApprovalResult:
    approved: bool
    approver: str
    reason: str


class Approver:
    def request(self, tool: str, args, reason: str, timeout: float) -> ApprovalResult:
        raise NotImplementedError


class DenyApprover(Approver):
    def request(self, tool, args, reason, timeout):
        return ApprovalResult(False, "none", "no human available to approve (non-interactive run)")


class TTYApprover(Approver):
    def __init__(self, stream_in=sys.stdin, stream_out=sys.stderr):
        self.inp, self.out = stream_in, stream_out

    def request(self, tool, args, reason, timeout):
        self.out.write(f"\n[agentbox] Approval needed: {reason}\n  {tool} {args!r}\n"
                       f"  Approve? [y/N] (auto-deny in {timeout:.0f}s): ")
        self.out.flush()
        ready, _, _ = select.select([self.inp], [], [], max(0.0, timeout))
        if not ready:
            self.out.write("\n")
            return ApprovalResult(False, "human", "no answer before the time budget ran out")
        answer = self.inp.readline().strip().lower()
        if answer in ("y", "yes"):
            return ApprovalResult(True, "human", "approved at the terminal")
        return ApprovalResult(False, "human", "denied at the terminal")


APPROVAL_MODES = ("ask", "deny")


def make_approver(mode: str) -> Approver:
    """ask:  ask a human at the terminal if there is one, otherwise deny.
    deny: never approve (refuse every call that needs approval)."""
    if mode == "deny":
        return DenyApprover()
    if mode == "ask":
        return TTYApprover() if sys.stdin.isatty() else DenyApprover()
    raise ValueError(f"unknown approval mode {mode!r}; use one of {APPROVAL_MODES}")
