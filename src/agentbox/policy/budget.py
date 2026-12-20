"""Budgets: tool-call count and wall-clock time.

  * max_tool_calls counts EVERY tool call the model makes, blocked ones too.
    The run stops when the model tries a call beyond the limit; that call is
    recorded but not executed.
  * max_seconds is wall-clock time from the start of the run (before the
    container starts). Each tool call is given only the time that is left,
    so one slow command cannot run past the end of the run.
"""
import time


class Budget:
    def __init__(self, max_tool_calls: int, max_seconds: float, clock=time.monotonic, start=None):
        self.max_tool_calls = max_tool_calls
        self.max_seconds = max_seconds
        self._clock = clock
        self._start = clock() if start is None else start
        self.tool_calls = 0

    def calls_left(self) -> bool:
        return self.tool_calls < self.max_tool_calls

    def record_call(self) -> None:
        self.tool_calls += 1

    def elapsed(self) -> float:
        return self._clock() - self._start

    def remaining(self) -> float:
        return max(0.0, self.max_seconds - self.elapsed())

    def time_up(self) -> bool:
        return self.elapsed() >= self.max_seconds

    def snapshot(self) -> dict:
        return {"tool_calls": self.tool_calls, "max_tool_calls": self.max_tool_calls,
                "seconds": round(self.elapsed(), 3), "max_seconds": self.max_seconds}
