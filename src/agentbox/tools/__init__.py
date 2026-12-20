"""Tool registry. Adding a tool = one new module + one line here."""
from .base import Tool, ToolResult
from .read_file import ReadFileTool
from .shell import ShellTool
from .write_file import WriteFileTool


def build_registry(policy) -> dict[str, Tool]:
    tools = [
        ReadFileTool(),
        WriteFileTool(),
        ShellTool(timeout_seconds=policy.shell_timeout_seconds),
    ]
    return {t.name: t for t in tools}


__all__ = ["Tool", "ToolResult", "build_registry"]
