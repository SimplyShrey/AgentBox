"""Workspace path rules, checked on the host before a file tool runs.

Decision: be strict and simple. A path must be relative and may not contain
'..' at all (even 'a/../b'). Symlinks are not resolved here; the in-sandbox
helper refuses to follow them. Simple rules are easy to explain and hard to
get wrong; agents never need '..' to work inside their own workspace.
"""


class PathError(ValueError):
    pass


def normalize_workspace_path(path) -> str:
    """Return the canonical relative form of `path`, or raise PathError."""
    if not isinstance(path, str):
        raise PathError("path must be a string")
    if not path:
        raise PathError("path is empty")
    if "\x00" in path:
        raise PathError("path contains a NUL byte")
    if path.startswith("/"):
        raise PathError("absolute paths are not allowed; paths are relative to the workspace root")
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if not parts:
        raise PathError("path refers to the workspace root, not a file")
    if ".." in parts:
        raise PathError("'..' is not allowed in paths")
    return "/".join(parts)
