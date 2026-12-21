"""Unit tests for the three tools: what they send to the sandbox and how they
turn the sandbox's reply into the result the agent sees. No Docker needed."""
import types
import unittest

import _setup  # noqa: F401
from agentbox.tools import build_registry
from agentbox.tools.read_file import ReadFileTool
from agentbox.tools.shell import MAX_OUTPUT_BYTES, ShellTool
from agentbox.tools.write_file import DEFAULT_MAX_WORKSPACE_BYTES, MAX_CONTENT_BYTES, WriteFileTool


class Stub:
    """Returns a canned response and remembers the request."""

    def __init__(self, response):
        self.response = response
        self.op = self.timeout = None

    def request(self, op, timeout):
        self.op, self.timeout = op, timeout
        return self.response


class Registry(unittest.TestCase):
    def test_exactly_the_three_tools(self):
        reg = build_registry(types.SimpleNamespace(shell_timeout_seconds=None))
        self.assertEqual(sorted(reg), ["read_file", "shell", "write_file"])


class Args(unittest.TestCase):
    def test_validation(self):
        r, w, s = ReadFileTool(), WriteFileTool(), ShellTool()
        self.assertIsNone(r.validate_args({"path": "a"}))
        self.assertIsNone(r.validate_args({"path": "a", "extra": 1}))  # extras ignored
        self.assertIn("missing", r.validate_args({}))
        self.assertIn("must be a string", r.validate_args({"path": 1}))
        self.assertIn("object", r.validate_args(["a"]))
        self.assertIn("content", w.validate_args({"path": "a"}))
        self.assertIn("larger", w.validate_args({"path": "a", "content": "x" * (MAX_CONTENT_BYTES + 1)}))
        self.assertIn("command", s.validate_args({}))


class ReadWrite(unittest.TestCase):
    def test_read_sends_normalised_path_and_returns_text(self):
        sb = Stub({"ok": True, "output": "hello", "truncated": False})
        res = ReadFileTool().execute(sb, {"path": "./docs//a.txt"}, timeout=7)
        self.assertEqual(sb.op, {"op": "read", "path": "docs/a.txt"})
        self.assertEqual(sb.timeout, 7)
        self.assertEqual((res.output, res.is_error), ("hello", False))

    def test_read_truncation_is_reported(self):
        res = ReadFileTool().execute(Stub({"ok": True, "output": "x", "truncated": True}), {"path": "a"}, 5)
        self.assertIn("[truncated", res.output)

    def test_sandbox_error_becomes_error_result(self):
        res = ReadFileTool().execute(Stub({"ok": False, "error": "symlinks are not followed"}), {"path": "a"}, 5)
        self.assertTrue(res.is_error)
        self.assertEqual(res.output, "error: symlinks are not followed")

    def test_write_returns_confirmation(self):
        sb = Stub({"ok": True, "output": "Wrote 2 bytes to a.txt"})
        res = WriteFileTool().execute(sb, {"path": "a.txt", "content": "hi"}, 5)
        self.assertEqual(sb.op["op"], "write")
        self.assertEqual(sb.op["path"], "a.txt")
        self.assertEqual(sb.op["content"], "hi")
        self.assertEqual(sb.op["max_workspace_bytes"], DEFAULT_MAX_WORKSPACE_BYTES)
        self.assertEqual(res.output, "Wrote 2 bytes to a.txt")

    def test_write_carries_the_workspace_quota_from_env(self):
        import os
        old = os.environ.get("AGENTBOX_MAX_WORKSPACE_BYTES")
        try:
            os.environ["AGENTBOX_MAX_WORKSPACE_BYTES"] = "123"
            sb = Stub({"ok": True, "output": "x"})
            WriteFileTool().execute(sb, {"path": "a", "content": "hi"}, 5)
            self.assertEqual(sb.op["max_workspace_bytes"], 123)
            os.environ["AGENTBOX_MAX_WORKSPACE_BYTES"] = "0"  # 0 disables the quota
            sb = Stub({"ok": True, "output": "x"})
            WriteFileTool().execute(sb, {"path": "a", "content": "hi"}, 5)
            self.assertNotIn("max_workspace_bytes", sb.op)
        finally:
            if old is None:
                os.environ.pop("AGENTBOX_MAX_WORKSPACE_BYTES", None)
            else:
                os.environ["AGENTBOX_MAX_WORKSPACE_BYTES"] = old


class Shell(unittest.TestCase):
    OK = {"ok": True, "output": "out", "exit_code": 0, "timed_out": False, "truncated": False}

    def test_sends_argv_and_globs(self):
        sb = Stub(self.OK)
        ShellTool().execute(sb, {"command": "grep -n 'a b' *.txt"}, timeout=9)
        self.assertEqual(sb.op["argv"], ["grep", "-n", "a b", "*.txt"])
        self.assertEqual(sb.op["globs"], [None, None, None, "*.txt"])
        self.assertEqual(sb.op["max_output"], MAX_OUTPUT_BYTES)
        self.assertEqual(sb.op["timeout"], 9)  # no per-call limit: all the time left

    def test_per_call_limit_is_the_smaller_one(self):
        sb = Stub(self.OK)
        ShellTool(timeout_seconds=2).execute(sb, {"command": "ls"}, timeout=9)
        self.assertEqual(sb.op["timeout"], 2)
        self.assertEqual(sb.timeout, 9)  # host still waits for the helper to report
        ShellTool(timeout_seconds=20).execute(sb, {"command": "ls"}, timeout=9)
        self.assertEqual(sb.op["timeout"], 9)

    def test_success_is_not_an_error(self):
        res = ShellTool().execute(Stub(self.OK), {"command": "ls"}, 5)
        self.assertFalse(res.is_error)
        self.assertEqual(res.output, "out")  # output untouched on success

    def test_non_zero_exit_is_a_failed_command(self):
        res = ShellTool().execute(Stub({**self.OK, "output": "ls: invalid option\n", "exit_code": 2}),
                                  {"command": "ls -z"}, 5)
        self.assertTrue(res.is_error)
        self.assertEqual(res.output, "ls: invalid option\n[exit code 2]")
        self.assertEqual(res.meta["exit_code"], 2)
        res = ShellTool().execute(Stub({**self.OK, "output": "", "exit_code": 1}), {"command": "grep x f"}, 5)
        self.assertEqual(res.output, "[exit code 1]")  # no output at all

    def test_timed_out_is_an_error(self):
        res = ShellTool(timeout_seconds=1).execute(Stub({**self.OK, "timed_out": True, "exit_code": -9}),
                                                   {"command": "ls"}, 5)
        self.assertTrue(res.is_error)
        self.assertIn("killed after 1.0s", res.output)
        self.assertNotIn("exit code", res.output)  # one reason, not two

    def test_truncated_output_is_reported(self):
        res = ShellTool().execute(Stub({**self.OK, "truncated": True}), {"command": "ls"}, 5)
        self.assertIn("[output truncated", res.output)

    def test_command_not_found(self):
        res = ShellTool().execute(Stub({"ok": False, "error": "command not found: nope"}), {"command": "nope"}, 5)
        self.assertTrue(res.is_error)


if __name__ == "__main__":
    unittest.main()
