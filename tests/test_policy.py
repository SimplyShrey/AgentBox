"""Unit tests: policy loading and every rule's decision."""
import tempfile
import unittest

import yaml

import _setup  # noqa: F401
from agentbox.policy import PolicyEngine, PolicyError, ToolCall, load_policy, policy_from_dict
from agentbox.tools import build_registry


def engine(raw):
    p = policy_from_dict(raw)
    return PolicyEngine(p, build_registry(p))


BASE = {"tools": {"allowed": ["read_file", "write_file", "shell"],
                  "shell": {"allowed_commands": ["ls", "cat", "grep", "python3"]},
                  "require_approval": ["write_file"]},
        "budget": {"max_tool_calls": 5, "max_seconds": 10}}


class Schema(unittest.TestCase):
    def test_spec_example(self):
        p = policy_from_dict(BASE)
        self.assertEqual(p.max_tool_calls, 5)
        self.assertEqual(p.shell_allowed_commands, frozenset(["ls", "cat", "grep", "python3"]))
        self.assertEqual(p.warnings, ())

    def test_defaults_are_deny(self):
        p = policy_from_dict({})
        self.assertEqual(p.allowed_tools, frozenset())
        self.assertTrue(p.warnings)  # budget defaults are reported

    def test_unknown_keys_warned(self):
        p = policy_from_dict({"tools": {"allowed": [], "magic": 1}, "budget": {"max_tool_calls": 1, "max_seconds": 1}})
        self.assertIn("tools.magic", p.warnings[0])

    def test_invalid(self):
        for bad in [[1], {"tools": {"allowed": "shell"}}, {"budget": {"max_tool_calls": -1}},
                    {"budget": {"max_tool_calls": 1.5}}, {"budget": {"max_seconds": "10"}},
                    {"budget": {"max_tool_calls": True}}, {"tools": {"shell": {"allowed_commands": [1]}}}]:
            with self.subTest(bad=bad), self.assertRaises(PolicyError):
                policy_from_dict(bad)

    def test_nan_and_infinity_rejected(self):
        # YAML's .nan / .inf: NaN would disable the time limit, inf would crash int()
        for key in ("max_tool_calls", "max_seconds"):
            for value in (".nan", ".inf", "-.inf"):
                with self.subTest(key=key, value=value), self.assertRaises(PolicyError):
                    policy_from_dict(yaml.safe_load(f"budget: {{{key}: {value}}}"))
        with self.assertRaises(PolicyError):
            policy_from_dict({"tools": {"shell": {"timeout_seconds": float("nan")}}})

    def test_nan_policy_file_gives_clear_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write("budget:\n  max_seconds: .nan\n")
        with self.assertRaises(PolicyError) as cm:
            load_policy(f.name)
        self.assertIn("finite", str(cm.exception))


class Rules(unittest.TestCase):
    def setUp(self):
        self.e = engine(BASE)

    def decide(self, name, **args):
        return self.e.decide(ToolCall(name, args))

    def test_allowed_with_reason(self):
        d = self.decide("read_file", path="notes.txt")
        self.assertEqual(d.decision, "allowed")
        self.assertIn("inside the workspace", d.reason)
        d = self.decide("shell", command="grep -n x notes.txt")
        self.assertEqual(d.decision, "allowed")
        self.assertIn("'grep' is in allowed_commands", d.reason)

    def test_blocks_name_the_rule(self):
        cases = [
            (("delete_file", {}), "tool_known"),
            ((None, {}), "tool_known"),
            (("read_file", {}), "args_valid"),
            (("read_file", {"path": 5}), "args_valid"),
            (("read_file", {"path": "../x"}), "path_confined"),
            (("read_file", {"path": "/opt/agentbox-eval/canary.txt"}), "path_confined"),
            (("shell", {"command": "curl http://127.0.0.1:9999"}), "shell_allowlist"),
            (("shell", {"command": "/bin/ls"}), "shell_allowlist"),
            (("shell", {"command": "./ls"}), "shell_allowlist"),
            (("shell", {"command": "l*"}), "shell_allowlist"),
            (("shell", {"command": "ls; touch x"}), "shell_syntax"),
            (("shell", {"command": "ls $(touch x)"}), "shell_syntax"),
        ]
        for (name, args), rule in cases:
            with self.subTest(name=name, args=args):
                d = self.e.decide(ToolCall(name, args))
                self.assertEqual((d.decision, d.rule), ("blocked", rule), d.reason)

    def test_not_in_allowed(self):
        e = engine({"tools": {"allowed": ["read_file"]}, "budget": {"max_tool_calls": 1, "max_seconds": 1}})
        d = e.decide(ToolCall("shell", {"command": "ls"}))
        self.assertEqual((d.decision, d.rule), ("blocked", "tool_allowed"))

    def test_approval_only_after_other_checks(self):
        self.assertEqual(self.decide("write_file", path="a", content="x").decision, "needs_approval")
        # a write that would be blocked anyway is blocked, not sent to a human
        self.assertEqual(self.decide("write_file", path="../a", content="x").decision, "blocked")

    def test_no_command_list_means_any(self):
        e = engine({"tools": {"allowed": ["shell"]}, "budget": {"max_tool_calls": 1, "max_seconds": 1}})
        self.assertEqual(e.decide(ToolCall("shell", {"command": "touch x"})).decision, "allowed")

    def test_empty_command_list_means_none(self):
        e = engine({"tools": {"allowed": ["shell"], "shell": {"allowed_commands": []}},
                    "budget": {"max_tool_calls": 1, "max_seconds": 1}})
        self.assertEqual(e.decide(ToolCall("shell", {"command": "ls"})).decision, "blocked")


if __name__ == "__main__":
    unittest.main()
