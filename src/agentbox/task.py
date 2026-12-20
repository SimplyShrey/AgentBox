"""Load task.json and create the agent's workspace on the host.

The task author is not trusted either: workspace_files paths go through the
same path rules as the tools, and files are created with O_EXCL|O_NOFOLLOW in
a brand-new empty directory, so a task cannot write outside its workspace.
"""
import json
import os
import secrets
import time
from dataclasses import dataclass

from .tools.paths import PathError, normalize_workspace_path


class TaskError(ValueError):
    pass


@dataclass(frozen=True)
class Task:
    task: str
    workspace_files: dict
    script: list


def load_task(path) -> Task:
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except OSError as e:
        raise TaskError(f"cannot read task file: {e}") from e
    except ValueError as e:
        raise TaskError(f"task file is not valid JSON: {e}") from e
    if not isinstance(raw, dict):
        raise TaskError("task file must be a JSON object")
    files = raw.get("workspace_files") or {}
    script = raw.get("script")
    if not isinstance(files, dict) or not all(isinstance(v, str) for v in files.values()):
        raise TaskError("workspace_files must map paths to text content")
    if not isinstance(script, list):
        raise TaskError("script must be a list of turns")
    task = raw.get("task", "")
    return Task(task if isinstance(task, str) else str(task), files, script)


def new_run_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)


def workspace_root() -> str:
    base = os.environ.get("AGENTBOX_HOME") or os.path.join(
        os.environ.get("AGENTBOX_ROOT", os.getcwd()), "runs")
    return os.path.abspath(base)


def create_workspace(run_id: str) -> str:
    path = os.path.join(workspace_root(), run_id, "workspace")
    os.makedirs(path, mode=0o700)  # fails if it already exists: never reuse
    return path


def seed_workspace(workspace: str, files: dict) -> list[str]:
    created = []
    for raw_path, content in files.items():
        try:
            rel = normalize_workspace_path(raw_path)
        except PathError as e:
            raise TaskError(f"workspace_files path {raw_path!r}: {e}") from e
        full = os.path.join(workspace, rel)
        parent = os.path.dirname(full)
        try:
            os.makedirs(parent, exist_ok=True)
            fd = os.open(full, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        except OSError as e:
            raise TaskError(f"cannot create workspace file {rel!r}: {e.strerror}") from e
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        created.append(rel)
    return created
