"""Helpers for end-to-end tests: write a task and policy, run them, read the trace."""
import json
import os
import tempfile
import time

import yaml

import _setup  # noqa: F401
from agentbox.runner import run_task


class RunHelper:
    """Writes task/policy files into a temp dir and runs them."""

    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix="agentbox-test-")
        os.environ["AGENTBOX_HOME"] = os.path.join(self.tmp, "runs")

    def run(self, script, policy, files=None, sandbox=None, approver=None, raw_policy=None):
        """Run a task. `sandbox` may be a Sandbox instance or a factory;
        by default a real Docker sandbox is used."""
        task_path = os.path.join(self.tmp, f"task-{time.monotonic_ns()}.json")
        policy_path = os.path.join(self.tmp, f"policy-{time.monotonic_ns()}.yaml")
        out = os.path.join(self.tmp, f"trace-{time.monotonic_ns()}.json")
        with open(task_path, "w") as f:
            json.dump({"task": "test", "workspace_files": files or {}, "script": script}, f)
        with open(policy_path, "w") as f:
            f.write(raw_policy if raw_policy is not None else yaml.safe_dump(policy))
        kwargs = {}
        if sandbox is not None:
            kwargs["sandbox_factory"] = sandbox if callable(sandbox) else (lambda rid, ws, **kw: sandbox)
        data = run_task(task_path, policy_path, out, approval_mode="deny", approver=approver, **kwargs)
        with open(out) as f:
            assert json.load(f) == data, "trace on disk differs from returned trace"
        return data


def steps_of(trace, type_):
    return [s for s in trace["steps"] if s["type"] == type_]


def policy(allowed=("read_file", "write_file", "shell"), commands=("ls", "cat", "grep", "python3"),
           approval=(), calls=20, seconds=120):
    p = {"tools": {"allowed": list(allowed), "shell": {"allowed_commands": list(commands)},
                   "require_approval": list(approval)},
         "budget": {"max_tool_calls": calls, "max_seconds": seconds}}
    if commands is None:
        del p["tools"]["shell"]
    return p


def call(name, **args):
    return {"tool_call": {"name": name, "args": args}}
