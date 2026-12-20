"""What a tool is.

A tool knows three things: its name, how to check its arguments, and how to
turn a call into one sandbox operation. Tools never touch the host directly;
everything goes through `sandbox.request(...)`.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class ToolResult:
    output: str                 # what the agent sees as the tool result
    is_error: bool = False
    meta: dict = field(default_factory=dict)  # extra facts for the trace only


class Tool(ABC):
    name: str = ""
    required_args: tuple = ()   # names of required string arguments
    path_args: tuple = ()       # arguments that are workspace paths

    def validate_args(self, args) -> str | None:
        """Return an error message, or None if the arguments are well-formed.
        Extra, unknown arguments are ignored."""
        if not isinstance(args, dict):
            return "args must be an object"
        for name in self.required_args:
            if name not in args:
                return f"missing required argument {name!r}"
            if not isinstance(args[name], str):
                return f"argument {name!r} must be a string"
        return None

    @abstractmethod
    def execute(self, sandbox, args: dict, timeout: float) -> ToolResult: ...


def result_from_response(resp: dict) -> ToolResult:
    """Convert a helper response into a ToolResult."""
    if not resp.get("ok"):
        return ToolResult(f"error: {resp.get('error', 'unknown error')}", is_error=True)
    meta = {k: v for k, v in resp.items() if k not in ("ok", "output")}
    return ToolResult(resp.get("output", ""), meta=meta)
