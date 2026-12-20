from .base import Tool, ToolResult, result_from_response
from .shellparse import parse_command

MAX_OUTPUT_BYTES = 100_000


def _note(output: str, note: str) -> str:
    """Append a [bracketed note] on its own line."""
    sep = "" if not output or output.endswith("\n") else "\n"
    return f"{output}{sep}[{note}]"


class ShellTool(Tool):
    """shell(command): run a command in the workspace; return stdout+stderr combined.

    A command that exits with a non-zero code, or is killed, is a failed tool
    call: the result is marked as an error and ends with "[exit code N]", so
    the agent (and a real LLM later) can tell failure from success.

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
            res.output = _note(res.output, f"output truncated at {MAX_OUTPUT_BYTES} bytes")
        if res.meta.get("timed_out"):
            res.output = _note(res.output, f"error: command killed after {limit:.1f}s")
            res.is_error = True
        elif res.meta.get("exit_code", 0) != 0:
            res.output = _note(res.output, f"exit code {res.meta['exit_code']}")
            res.is_error = True
        return res
