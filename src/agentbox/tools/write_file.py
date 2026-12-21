import os

from .base import Tool, ToolResult, result_from_response
from .paths import normalize_workspace_path

MAX_CONTENT_BYTES = 10_000_000
# One file is capped above; this caps the WHOLE workspace per run, so repeated
# writes cannot fill the host disk. The helper enforces it against the real
# workspace size. Override with AGENTBOX_MAX_WORKSPACE_BYTES (0 disables it).
DEFAULT_MAX_WORKSPACE_BYTES = 50_000_000


def workspace_limit() -> int:
    raw = os.environ.get("AGENTBOX_MAX_WORKSPACE_BYTES")
    if raw is None:
        return DEFAULT_MAX_WORKSPACE_BYTES
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_MAX_WORKSPACE_BYTES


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
        limit = workspace_limit()
        if limit > 0:
            op["max_workspace_bytes"] = limit
        return result_from_response(sandbox.request(op, timeout))
