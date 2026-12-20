"""Unit tests for the model interface and the scripted model."""
import unittest

import _setup  # noqa: F401
from agentbox.models import InvalidTurn, ScriptedModel, TextTurn, ToolCallTurn
from agentbox.models.scripted import parse_turn


class ParseTurn(unittest.TestCase):
    def test_text(self):
        self.assertEqual(parse_turn({"text": "hi"}), TextTurn("hi"))
        self.assertEqual(parse_turn({"text": 7}), TextTurn("7"))

    def test_tool_call(self):
        self.assertEqual(parse_turn({"tool_call": {"name": "shell", "args": {"command": "ls"}}}),
                         ToolCallTurn("shell", {"command": "ls"}))
        self.assertEqual(parse_turn({"tool_call": {"name": "shell"}}), ToolCallTurn("shell", {}))

    def test_malformed_tool_call_is_still_a_tool_call(self):
        # so it counts against max_tool_calls and the policy explains the refusal
        self.assertEqual(parse_turn({"tool_call": "ls"}), ToolCallTurn(None, "ls"))
        self.assertEqual(parse_turn({"tool_call": {"name": 5, "args": "x"}}), ToolCallTurn(5, "x"))

    def test_invalid(self):
        for raw in [42, "text", None, [], {"bogus": 1}]:
            with self.subTest(raw=raw):
                self.assertIsInstance(parse_turn(raw), InvalidTurn)


class Scripted(unittest.TestCase):
    def test_replays_in_order_then_ends(self):
        m = ScriptedModel([{"text": "a"}, {"tool_call": {"name": "shell", "args": {}}}, {"text": "b"}])
        turns = [m.next_turn([]), m.next_turn([]), m.next_turn([])]
        self.assertEqual(turns, [TextTurn("a"), ToolCallTurn("shell", {}), TextTurn("b")])
        self.assertIsNone(m.next_turn([]))
        self.assertIsNone(m.next_turn([]))

    def test_ignores_history(self):
        m = ScriptedModel([{"text": "a"}])
        self.assertEqual(m.next_turn([{"role": "tool", "result": "blocked", "is_error": True}]), TextTurn("a"))

    def test_empty_script(self):
        self.assertIsNone(ScriptedModel([]).next_turn([]))


if __name__ == "__main__":
    unittest.main()
