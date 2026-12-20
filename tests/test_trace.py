"""Unit tests for the trace recorder."""
import json
import os
import tempfile
import unittest

import _setup  # noqa: F401
from agentbox.trace import Trace


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class TraceTests(unittest.TestCase):
    def test_steps_are_numbered_and_timed(self):
        clock = FakeClock()
        t = Trace("run1", clock=clock)
        t.add("llm", output="hi")
        clock.now += 1.5
        t.add("tool_call", call_id=1, tool="shell", args={"command": "ls"})
        self.assertEqual([s["step"] for s in t.steps], [1, 2])
        self.assertEqual(t.steps[0], {"step": 1, "type": "llm", "output": "hi", "t": 0.0})
        self.assertEqual(t.steps[1]["t"], 1.5)

    def test_to_dict_has_required_fields(self):
        t = Trace("run1")
        t.meta["workspace"] = "/w"
        t.add("llm", output="x")
        d = t.to_dict("completed", "script finished")
        self.assertEqual(d["status"], "completed")
        self.assertEqual(d["workspace"], "/w")
        self.assertEqual(len(d["steps"]), 1)

    def test_write_is_valid_json_and_atomic(self):
        d = tempfile.mkdtemp()
        out = os.path.join(d, "nested", "trace.json")  # parent is created
        t = Trace("run1")
        t.add("llm", output="unicode ✓ and \"quotes\"")
        Trace.write(t.to_dict("completed", "ok"), out)
        Trace.write(t.to_dict("stopped", "again"), out)  # overwrite works
        with open(out, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["status"], "stopped")
        self.assertEqual(data["steps"][0]["output"], "unicode ✓ and \"quotes\"")
        self.assertEqual(os.listdir(os.path.dirname(out)), ["trace.json"])  # no temp files left


if __name__ == "__main__":
    unittest.main()
