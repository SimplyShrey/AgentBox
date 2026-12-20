"""The scripted model: replays the `script` list from task.json, one turn at a time.

It does not react to tool results. When the script runs out, it returns None
and the run ends with `completed`.
"""
from .base import InvalidTurn, Model, TextTurn, ToolCallTurn


def parse_turn(raw):
    if not isinstance(raw, dict):
        return InvalidTurn(raw, "turn must be an object")
    if "tool_call" in raw:
        tc = raw["tool_call"]
        if not isinstance(tc, dict):
            # Still a tool call attempt: it counts against the budget and the
            # policy refuses it with a clear reason.
            return ToolCallTurn(None, tc)
        return ToolCallTurn(tc.get("name"), tc.get("args", {}))
    if "text" in raw:
        text = raw["text"]
        return TextTurn(text if isinstance(text, str) else str(text))
    return InvalidTurn(raw, "turn has neither 'text' nor 'tool_call'")


class ScriptedModel(Model):
    def __init__(self, script: list):
        self._script = list(script)
        self._index = 0

    def next_turn(self, history):
        if self._index >= len(self._script):
            return None
        raw = self._script[self._index]
        self._index += 1
        return parse_turn(raw)
