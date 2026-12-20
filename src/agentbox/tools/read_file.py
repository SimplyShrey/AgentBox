from .base import Tool, ToolResult, result_from_response
from .paths import normalize_workspace_path


class ReadFileTool(Tool):
    """read_file(path): return the text of a file in the workspace."""
    name = "read_file"
    required_args = ("path",)
    path_args = ("path",)

    def execute(self, sandbox, args, timeout) -> ToolResult:
        path = normalize_workspace_path(args["path"])
        res = result_from_response(sandbox.request({"op": "read", "path": path}, timeout))
        if res.meta.get("truncated"):
            res.output += "\n[truncated: file is larger than 1 MB]"
        return res
