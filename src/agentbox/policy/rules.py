"""Policy rules. Each rule checks ONE thing about a tool call.

A rule returns:
  * Decision("blocked", ...)        -> the call is refused, with a reason
  * Decision("needs_approval", ...) -> a human must approve it
  * Decision("allowed", ...)        -> this rule is satisfied (reason = why)
  * None                            -> the rule does not apply to this call

The engine runs them in order and stops at the first block, so the trace
always names the exact rule that refused a call. A new requirement usually
means one new Rule class added to default_rules().
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass

from ..tools.paths import PathError, normalize_workspace_path
from ..tools.shellparse import ShellSyntaxError, parse_command

ALLOWED, BLOCKED, NEEDS_APPROVAL = "allowed", "blocked", "needs_approval"


@dataclass(frozen=True)
class ToolCall:
    name: object   # as the model sent it; may be malformed
    args: object


@dataclass(frozen=True)
class Decision:
    decision: str  # allowed | blocked | needs_approval
    rule: str
    reason: str


class Rule(ABC):
    name = ""

    def __init__(self, policy, tools):
        self.policy = policy
        self.tools = tools

    def ok(self, reason):
        return Decision(ALLOWED, self.name, reason)

    def block(self, reason):
        return Decision(BLOCKED, self.name, reason)

    @abstractmethod
    def check(self, call: ToolCall) -> Decision | None: ...


class ToolKnown(Rule):
    name = "tool_known"

    def check(self, call):
        if not isinstance(call.name, str) or call.name not in self.tools:
            return self.block(f"unknown tool {call.name!r}; tools are {sorted(self.tools)}")
        return None


class ToolAllowed(Rule):
    name = "tool_allowed"

    def check(self, call):
        if call.name not in self.policy.allowed_tools:
            return self.block(f"tool {call.name!r} is not in tools.allowed "
                              f"{sorted(self.policy.allowed_tools)}")
        return self.ok(f"tool {call.name!r} is in tools.allowed")


class ArgsValid(Rule):
    name = "args_valid"

    def check(self, call):
        err = self.tools[call.name].validate_args(call.args)
        return self.block(f"invalid arguments: {err}") if err else None


class PathConfined(Rule):
    name = "path_confined"

    def check(self, call):
        notes = []
        for arg in self.tools[call.name].path_args:
            try:
                norm = normalize_workspace_path(call.args[arg])
            except PathError as e:
                return self.block(f"{arg} {call.args[arg]!r} rejected: {e}")
            notes.append(f"{arg} {norm!r} is inside the workspace")
        return self.ok("; ".join(notes)) if notes else None


class ShellCommand(Rule):
    """Parses the command (shell_syntax) and checks the program name (shell_allowlist)."""
    name = "shell_allowlist"

    def check(self, call):
        if call.name != "shell":
            return None
        try:
            words = parse_command(call.args["command"])
        except ShellSyntaxError as e:
            return Decision(BLOCKED, "shell_syntax", str(e))
        program = words[0]
        if program.pattern is not None:
            return self.block("the command name may not contain wildcards")
        if "/" in program.text:
            return self.block(f"command {program.text!r} must be a bare program name, not a path")
        allowed = self.policy.shell_allowed_commands
        if allowed is None:
            return self.ok(f"no allowed_commands list in policy; {program.text!r} permitted")
        if program.text not in allowed:
            return self.block(f"command {program.text!r} is not in allowed_commands {sorted(allowed)}")
        return self.ok(f"command {program.text!r} is in allowed_commands")


class RequireApproval(Rule):
    name = "require_approval"

    def check(self, call):
        if call.name in self.policy.require_approval:
            return Decision(NEEDS_APPROVAL, self.name,
                            f"tool {call.name!r} is listed in tools.require_approval")
        return None


def default_rules(policy, tools) -> list[Rule]:
    """Order matters: cheap structural checks first, human approval last
    (never ask a human about a call that would be blocked anyway)."""
    classes = [ToolKnown, ToolAllowed, ArgsValid, PathConfined, ShellCommand, RequireApproval]
    return [cls(policy, tools) for cls in classes]
