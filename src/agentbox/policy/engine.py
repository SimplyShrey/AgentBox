"""The policy engine: runs every rule against a tool call, in order."""
from .rules import ALLOWED, BLOCKED, Decision, ToolCall, default_rules


class PolicyEngine:
    def __init__(self, policy, tools, rules=None):
        self.rules = rules if rules is not None else default_rules(policy, tools)

    def decide(self, call: ToolCall) -> Decision:
        notes = []
        for rule in self.rules:
            d = rule.check(call)
            if d is None:
                continue
            if d.decision == ALLOWED:
                notes.append(d.reason)
                continue
            return d  # blocked or needs_approval: first one wins
        return Decision(ALLOWED, "all_rules_passed", "; ".join(notes) or "no rule objected")


__all__ = ["PolicyEngine", "ToolCall", "Decision", "BLOCKED", "ALLOWED"]
