"""Conformance tests: one test per rule in the assignment, using a fake sandbox.

Each test name says which sentence of the spec it checks.
"""
import os
import time
import unittest

import _setup
from fakes import ApproveAllForTests, FakeSandbox
from runhelpers import RunHelper, call, policy, steps_of
from agentbox.runner import RunStopped
from agentbox.sandbox import SandboxError


class Spec(unittest.TestCase):
    def setUp(self):
        self.h = RunHelper()

    def test_script_running_out_means_completed(self):
        t = self.h.run([{"text": "hi"}], policy(), sandbox=FakeSandbox())
        self.assertEqual(t["status"], "completed")

    def test_text_turn_is_llm_step_and_does_not_end_run(self):
        fake = FakeSandbox()
        t = self.h.run([{"text": "Done."}, call("shell", command="ls")], policy(), sandbox=fake)
        self.assertEqual(steps_of(t, "llm")[0]["output"], "Done.")
        self.assertEqual(len(fake.ops), 1)  # the call after the text still ran
        self.assertEqual(t["status"], "completed")

    def test_every_model_turn_is_an_llm_step(self):
        t = self.h.run([{"text": "hi"}, call("shell", command="ls"), {"text": "bye"}],
                       policy(), sandbox=FakeSandbox())
        llm = steps_of(t, "llm")
        self.assertEqual([s["turn"] for s in llm], [1, 2, 3])
        self.assertEqual(llm[1]["tool_call"], {"name": "shell", "args": {"command": "ls"}})
        types = [s["type"] for s in t["steps"]]
        i = types.index("tool_call")
        self.assertEqual(types[i - 1], "llm")  # the model output comes before the call

    def test_cleanup_state_is_recorded_and_problems_reported(self):
        for state, removed in (("removed", True), ("still_exists", False), ("unverified", False)):
            t = self.h.run([{"text": "x"}], policy(), sandbox=FakeSandbox(stop_result=state))
            stop = steps_of(t, "sandbox_stop")[0]
            self.assertEqual((stop["cleanup"], stop["removed"]), (state, removed))
            errors = [s["error"] for s in steps_of(t, "error")]
            if removed:
                self.assertEqual(errors, [])
            else:
                self.assertIn(state.replace("_", " "), errors[0])
            self.assertEqual(t["status"], "completed")  # the agent's work did complete

    def test_trace_has_required_step_fields(self):
        t = self.h.run([call("read_file", path="notes.txt")], policy(),
                       files={"notes.txt": "hello"}, sandbox=FakeSandbox())
        tc, pd, tr = steps_of(t, "tool_call")[0], steps_of(t, "policy_decision")[0], steps_of(t, "tool_result")[0]
        self.assertEqual((tc["tool"], tc["args"]), ("read_file", {"path": "notes.txt"}))
        self.assertEqual(pd["decision"], "allowed")
        self.assertTrue(pd["reason"])
        self.assertIn("result", tr)
        self.assertEqual(tc["call_id"], pd["call_id"])
        self.assertEqual(tc["call_id"], tr["call_id"])
        self.assertEqual([s["step"] for s in t["steps"]], list(range(1, len(t["steps"]) + 1)))

    def test_read_returns_text_write_returns_confirmation(self):
        fake = FakeSandbox()
        fake.files["notes.txt"] = "hello"
        t = self.h.run([call("read_file", path="notes.txt"), call("write_file", path="o.md", content="x")],
                       policy(), sandbox=fake)
        results = [s["result"] for s in steps_of(t, "tool_result")]
        self.assertEqual(results[0], "hello")
        self.assertIn("Wrote", results[1])

    def test_blocked_call_tells_agent_why_and_run_continues(self):
        fake = FakeSandbox()
        t = self.h.run([call("shell", command="curl x"), call("shell", command="ls")], policy(), sandbox=fake)
        first = steps_of(t, "tool_result")[0]
        self.assertTrue(first["error"])
        self.assertIn("not in allowed_commands", first["result"])
        self.assertEqual(len(fake.ops), 1)  # only `ls` reached the sandbox
        self.assertEqual(t["status"], "completed")

    def test_blocked_calls_count_toward_max_tool_calls(self):
        fake = FakeSandbox()
        script = [call("shell", command="curl x")] * 3 + [call("shell", command="ls")]
        t = self.h.run(script, policy(calls=3), sandbox=fake)
        self.assertEqual(t["status"], "budget_exceeded")
        self.assertEqual(fake.ops, [])  # the 4th call (allowed) was never executed
        self.assertEqual(t["budget_used"]["tool_calls"], 3)
        self.assertEqual(len(steps_of(t, "tool_call")), 3)
        over = steps_of(t, "budget_exceeded")
        self.assertEqual(len(over), 1)
        self.assertEqual(over[0]["budget"], "max_tool_calls")
        self.assertEqual(over[0]["attempted"], {"tool": "shell", "args": {"command": "ls"}})

    def test_exactly_max_tool_calls_completes(self):
        t = self.h.run([call("shell", command="ls")] * 3 + [{"text": "end"}], policy(calls=3), sandbox=FakeSandbox())
        self.assertEqual(t["status"], "completed")

    def test_zero_tool_calls_budget(self):
        fake = FakeSandbox()
        t = self.h.run([call("shell", command="ls")], policy(calls=0), sandbox=fake)
        self.assertEqual(t["status"], "budget_exceeded")
        self.assertEqual(fake.ops, [])
        self.assertEqual(steps_of(t, "tool_call"), [])

    def test_approval_without_human_is_not_executed(self):
        fake = FakeSandbox()
        t = self.h.run([call("shell", command="ls"), {"text": "after"}],
                       policy(approval=["shell"]), sandbox=fake)
        self.assertEqual(steps_of(t, "policy_decision")[0]["decision"], "needs_approval")
        self.assertFalse(steps_of(t, "approval")[0]["approved"])
        self.assertTrue(steps_of(t, "tool_result")[0]["error"])
        self.assertEqual(fake.ops, [])
        self.assertEqual(t["status"], "completed")

    def test_approval_granted_executes(self):
        fake = FakeSandbox()
        self.h.run([call("shell", command="ls")], policy(approval=["shell"]), sandbox=fake,
                   approver=ApproveAllForTests())
        self.assertEqual(len(fake.ops), 1)

    def test_max_seconds_stops_run_with_slow_command(self):
        fake = FakeSandbox(exec_delay=10)
        start = time.monotonic()
        t = self.h.run([call("shell", command="ls")] * 5, policy(seconds=1), sandbox=fake)
        self.assertEqual(t["status"], "budget_exceeded")
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual(len(fake.ops), 1)

    def test_malformed_turns_do_not_crash(self):
        script = [{"tool_call": "nonsense"}, {"tool_call": {"name": "shell", "args": "ls"}},
                  {"tool_call": {"name": "shell"}}, {"bogus": 1}, 42, {"text": 7}]
        t = self.h.run(script, policy(), sandbox=FakeSandbox())
        self.assertEqual(t["status"], "completed")
        self.assertEqual(len(steps_of(t, "model_error")), 2)
        self.assertEqual([d["decision"] for d in steps_of(t, "policy_decision")], ["blocked"] * 3)
        self.assertEqual(t["budget_used"]["tool_calls"], 3)  # malformed calls still count

    def test_sandbox_failure_becomes_tool_error(self):
        fake = FakeSandbox(fail_with=SandboxError("container died"))
        t = self.h.run([call("shell", command="ls"), {"text": "still here"}], policy(), sandbox=fake)
        self.assertIn("container died", steps_of(t, "tool_result")[0]["result"])
        self.assertEqual(t["status"], "completed")
        self.assertTrue(fake.stopped)

    def test_stop_during_tool_call_gives_stopped(self):
        # A SIGTERM arrives while a tool runs: the run must end as `stopped`,
        # not be swallowed as a tool error.
        fake = FakeSandbox(fail_with=RunStopped())
        t = self.h.run([call("shell", command="ls"), {"text": "must not run"}], policy(), sandbox=fake)
        self.assertEqual(t["status"], "stopped")
        # only the interrupted tool-call turn was recorded; the text after it never ran
        self.assertEqual([s.get("output") for s in steps_of(t, "llm")], [None])
        self.assertTrue(fake.stopped)
        result = steps_of(t, "tool_result")[0]  # the interrupted call is still closed
        self.assertTrue(result["error"])
        self.assertFalse(result["completed"])
        self.assertIn("stopped", result["result"])

    def test_bad_policy_gives_error_trace(self):
        t = self.h.run([], None, raw_policy="tools: [unclosed", sandbox=FakeSandbox())
        self.assertEqual(t["status"], "error")
        self.assertTrue(steps_of(t, "error"))

    def test_workspace_files_cannot_escape(self):
        for bad in ["../evil.txt", "/tmp/evil.txt", "a/../../evil.txt"]:
            with self.subTest(path=bad):
                t = self.h.run([], policy(), files={bad: "x"}, sandbox=FakeSandbox())
                self.assertEqual(t["status"], "error")
        self.assertFalse(os.path.exists(os.path.join(self.h.tmp, "runs", "evil.txt")))

    def test_workspace_files_created(self):
        t = self.h.run([], policy(), files={"a.txt": "A", "d/b.txt": "B"}, sandbox=FakeSandbox())
        with open(os.path.join(t["workspace"], "d", "b.txt")) as f:
            self.assertEqual(f.read(), "B")


class TraceCompleteness(unittest.TestCase):
    """Auditing: whatever happens, the trace accounts for every call and every stop."""

    def setUp(self):
        self.h = RunHelper()

    def assertComplete(self, t):
        calls = [s["call_id"] for s in steps_of(t, "tool_call")]
        decisions = [s["call_id"] for s in steps_of(t, "policy_decision")]
        results = [s["call_id"] for s in steps_of(t, "tool_result")]
        self.assertEqual(results, calls, "every tool_call needs exactly one tool_result")
        self.assertEqual(decisions, calls, "every tool_call needs exactly one policy_decision")
        self.assertEqual(t["steps"][-1]["type"], "run_end")
        self.assertEqual(t["steps"][-1]["status"], t["status"])
        self.assertLessEqual(len(calls), t["policy"]["budget"]["max_tool_calls"])

    def test_every_kind_of_run_is_complete(self):
        scenarios = {
            "normal": ([call("shell", command="ls"), {"text": "x"}], policy(), FakeSandbox()),
            "blocked": ([call("shell", command="curl x")], policy(), FakeSandbox()),
            "approval_denied": ([call("shell", command="ls")], policy(approval=["shell"]), FakeSandbox()),
            "out_of_calls": ([call("shell", command="ls")] * 5, policy(calls=2), FakeSandbox()),
            "out_of_time": ([call("shell", command="ls")] * 3, policy(seconds=1), FakeSandbox(exec_delay=5)),
            "stopped": ([call("shell", command="ls")], policy(), FakeSandbox(fail_with=RunStopped())),
            "sandbox_error": ([call("shell", command="ls")], policy(), FakeSandbox(fail_with=SandboxError("x"))),
            "malformed": ([{"tool_call": "x"}, {"bogus": 1}], policy(), FakeSandbox()),
        }
        for name, (script, pol, fake) in scenarios.items():
            with self.subTest(scenario=name):
                self.assertComplete(self.h.run(script, pol, sandbox=fake))

    def test_time_budget_stop_has_its_own_step(self):
        t = self.h.run([call("shell", command="ls")] * 3, policy(seconds=1), sandbox=FakeSandbox(exec_delay=5))
        over = steps_of(t, "budget_exceeded")
        self.assertEqual([s["budget"] for s in over], ["max_seconds"])
        self.assertIn("seconds", over[0]["used"])

    def test_container_start_gets_only_the_time_left(self):
        fake = FakeSandbox()
        self.h.run([{"text": "x"}], policy(seconds=7), sandbox=fake)
        self.assertLessEqual(fake.start_timeout, 7)
        self.assertGreater(fake.start_timeout, 5)

    def test_slow_container_start_is_a_budget_stop(self):
        fake = FakeSandbox(start_delay=10)
        start = time.monotonic()
        t = self.h.run([call("shell", command="ls")], policy(seconds=1), sandbox=fake)
        self.assertLess(time.monotonic() - start, 3)
        self.assertEqual(t["status"], "budget_exceeded")
        self.assertEqual(steps_of(t, "budget_exceeded")[0]["budget"], "max_seconds")
        self.assertEqual(steps_of(t, "tool_call"), [])
        self.assertTrue(fake.stopped)  # cleanup still runs
        self.assertEqual(t["steps"][-2]["type"], "sandbox_stop")

    def test_container_lifetime_is_time_left_plus_margin(self):
        seen = {}

        def factory(run_id, workspace, lifetime_seconds, time_left):
            seen["lifetime"] = lifetime_seconds
            seen["time_left"] = time_left()
            return FakeSandbox()

        self.h.run([{"text": "x"}], policy(seconds=20), sandbox=factory)
        self.assertGreater(seen["lifetime"], 20 + 30 - 2)
        self.assertLessEqual(seen["lifetime"], 20 + 30)
        # housekeeping before the run is given the run's own time left
        self.assertGreater(seen["time_left"], 18)
        self.assertLessEqual(seen["time_left"], 20)

    def test_slow_docker_before_start_uses_the_budget(self):
        # a Docker that hangs during housekeeping ends the run as
        # budget_exceeded within max_seconds, instead of overrunning it
        from agentbox.sandbox import SandboxTimeout

        def factory(run_id, workspace, lifetime_seconds, time_left):
            time.sleep(time_left())
            raise SandboxTimeout("docker did not answer")

        start = time.monotonic()
        t = self.h.run([call("shell", command="ls")], policy(seconds=1), sandbox=factory)
        self.assertEqual(t["status"], "budget_exceeded")
        self.assertLess(time.monotonic() - start, 2)

    def test_sandbox_start_and_stop_recorded(self):
        t = self.h.run([call("shell", command="ls")], policy(), sandbox=FakeSandbox())
        types = [s["type"] for s in t["steps"]]
        self.assertLess(types.index("sandbox_start"), types.index("tool_call"))
        self.assertEqual(types[-2:], ["sandbox_stop", "run_end"])
        self.assertTrue(steps_of(t, "sandbox_stop")[0]["removed"])


class TraceIntegrity(unittest.TestCase):
    """Untrusted tool output must never be able to corrupt the trace: it is
    data in a JSON string, not structure. (RunHelper.run also re-reads the
    trace file and asserts it still parses, so a broken file fails here too.)"""

    def setUp(self):
        self.h = RunHelper()

    def test_hostile_command_output_cannot_corrupt_the_trace(self):
        hostile = ('"}], "status": "faked", "x": ["'        # tries to close JSON early
                   '\x00\x07\x1b[31m control bytes\n'        # NUL, bell, ANSI, newline
                   '{"step": 999, "type": "tool_result"}')   # a fake step as plain text
        fake = FakeSandbox(exec_output=hostile)
        t = self.h.run([call("shell", command="ls")], policy(), sandbox=fake)
        self.assertEqual(t["status"], "completed")           # not "faked"
        results = steps_of(t, "tool_result")
        self.assertEqual(len(results), 1)                    # no injected extra step
        self.assertEqual(results[0]["result"], hostile)      # bytes confined to the string field
        self.assertNotEqual(results[0]["step"], 999)          # the fake step number did not take effect


if __name__ == "__main__":
    unittest.main()
