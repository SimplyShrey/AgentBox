"""The model interface.

The runner only ever calls `model.next_turn(history)`. The scripted model
ignores the history; a real LLM adapter would turn `history` into chat
messages, call the API with the three tool definitions, and convert the
reply into a TextTurn or ToolCallTurn. Nothing else in AgentBox changes.

`history` is a list of plain dicts, in order:
  {"role": "assistant", "text": "..."}
  {"role": "assistant", "tool_call": {"id": 1, "name": "...", "args": {...}}}
  {"role": "tool", "call_id": 1, "result": "...", "is_error": false}
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class TextTurn:
    text: str


@dataclass(frozen=True)
class ToolCallTurn:
    name: object  # kept exactly as the model sent it; the policy validates
    args: object


@dataclass(frozen=True)
class InvalidTurn:
    raw: object
    error: str


Turn = TextTurn | ToolCallTurn | InvalidTurn


class Model(ABC):
    @abstractmethod
    def next_turn(self, history: list[dict]) -> Turn | None:
        """Return the next turn, or None when the model is finished."""
