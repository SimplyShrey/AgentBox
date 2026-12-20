from .base import Tool, ToolResult, result_from_response
from .paths import normalize_workspace_path

MAX_CONTENT_BYTES = 10_000_000


class WriteFileTool(Tool):
    """write_file(path, content): create or overwrite a file in the workspace.
    Missing parent directories are created."""
    name = "write_file"
    required_args = ("path", "content")
    path_args = ("path",)

    def validate_args(self, args):
        err = super().validate_args(args)
        if err is None and len(args["content"].encode("utf-8", "surrogatepass")) > MAX_CONTENT_BYTES:
            return f"content is larger than {MAX_CONTENT_BYTES} bytes"
        return err

    def execute(self, sandbox, args, timeout) -> ToolResult:
        path = normalize_workspace_path(args["path"])
        op = {"op": "write", "path": path, "content": args["content"]}
        return result_from_response(sandbox.request(op, timeout))
