from .base import Tool, ToolResult, result_from_response
from .shellparse import parse_command

MAX_OUTPUT_BYTES = 100_000


class ShellTool(Tool):
    """shell(command): run a command in the workspace; return stdout+stderr combined.

    `timeout_seconds` (optional, from the policy) limits a single command.
    Without it a command may run until the run's own time budget is used up.
    """
    name = "shell"
    required_args = ("command",)

    def __init__(self, timeout_seconds: float | None = None):
        self.timeout_seconds = timeout_seconds

    def execute(self, sandbox, args, timeout) -> ToolResult:
        words = parse_command(args["command"])  # same parser as the policy check
        limit = timeout if self.timeout_seconds is None else min(timeout, self.timeout_seconds)
        op = {
            "op": "exec",
            "argv": [w.text for w in words],
            "globs": [w.pattern for w in words],
            "timeout": limit,
            "max_output": MAX_OUTPUT_BYTES,
        }
        res = result_from_response(sandbox.request(op, timeout))
        if res.is_error:
            return res
        if res.meta.get("truncated"):
            res.output += f"\n[output truncated at {MAX_OUTPUT_BYTES} bytes]"
        if res.meta.get("timed_out"):
            res.output += f"\n[error: command killed after {limit:.1f}s]"
            res.is_error = True
        return res
