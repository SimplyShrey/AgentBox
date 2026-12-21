"""Tests for `agentbox check`: the dry run, each lint rule, and the CLI.
No Docker needed: check never runs anything."""
import contextlib
import io
import json
import os
import tempfile
import unittest

import yaml

import _setup  # noqa: F401
from fakes import FakeSandbox
from runhelpers import RunHelper, call, steps_of
from agentbox.check import analyze, dry_run
from agentbox.cli import main
from agentbox.policy import policy_from_dict
from agentbox.task import Task, load_task

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX_TASK = os.path.join(ROOT, "examples", "task.json")
EX_POLICY = os.path.join(ROOT, "examples", "policy.yaml")


def pol(allowed=("read_file",), commands=None, approval=(), calls=10, seconds=30, extra=None):
    raw = {"tools": {"allowed": list(allowed)}, "budget": {"max_tool_calls": calls, "max_seconds": seconds}}
    if commands is not None:
        raw["tools"]["shell"] = {"allowed_commands": list(commands)}
    if approval:
        raw["tools"]["require_approval"] = list(approval)
    for k, v in (extra or {}).items():
        raw[k] = v
    return policy_from_dict(raw)


def ids(report):
    return {f["id"] for f in report["findings"]}


def report_for(policy, script):
    return analyze(policy, Task("t", {}, script))


class Example(unittest.TestCase):
    def setUp(self):
        with open(EX_POLICY) as f:
            self.raw_policy = yaml.safe_load(f)
        self.task = load_task(EX_TASK)
        self.report = analyze(policy_from_dict(self.raw_policy), self.task)

    def test_predictions_and_findings(self):
        s = self.report["summary"]
        self.assertEqual((s["allowed"], s["blocked"], s["needs_approval"]), (4, 3, 0))
        self.assertEqual([p["rule"] for p in self.report["predictions"][4:]],
                         ["path_confined", "shell_allowlist", "shell_syntax"])
        self.assertEqual(ids(self.report), {"AB001", "AB002", "AB007"})
        ab007 = next(f for f in self.report["findings"] if f["id"] == "AB007")
        self.assertIn("cat, python3", ab007["title"])
        self.assertEqual(self.report["findings"][0]["severity"], "high")  # sorted by severity

    def test_dry_run_agrees_with_a_real_run(self):
        # check must never disagree with run: same engine, same budget rule
        t = RunHelper().run(self.task.script, self.raw_policy, sandbox=FakeSandbox())
        actual = [(s["decision"], s["rule"]) for s in steps_of(t, "policy_decision")]
        predicted = [(p["decision"], p["rule"]) for p in self.report["predictions"]]
        self.assertEqual(predicted, actual)


class Rules(unittest.TestCase):
    def test_ab001_interpreter(self):
        r = report_for(pol(["shell"], ["ls", "python3", "bash"]), [call("shell", command="ls")])
        f = next(f for f in r["findings"] if f["id"] == "AB001")
        self.assertEqual(f["severity"], "high")
        self.assertIn("bash, python3", f["title"])

    def test_ab002_only_without_approval(self):
        self.assertIn("AB002", ids(report_for(pol(["shell"], ["ls"]), [call("shell", command="ls")])))
        self.assertNotIn("AB002", ids(report_for(pol(["shell"], ["ls"], approval=["shell"]),
                                                 [call("shell", command="ls")])))

    def test_ab003_unused_tool(self):
        r = report_for(pol(["read_file", "write_file"]), [call("read_file", path="a")])
        f = next(f for f in r["findings"] if f["id"] == "AB003")
        self.assertIn("write_file", f["title"])

    def test_ab004_exec_capable(self):
        r = report_for(pol(["shell"], ["find", "ls"]), [call("shell", command="find .")])
        f = next(f for f in r["findings"] if f["id"] == "AB004")
        self.assertIn("find", f["title"])
        self.assertIn("-exec", f["detail"])

    def test_ab005_generous_and_default_budgets(self):
        r = report_for(pol(calls=500), [call("read_file", path="a")])
        self.assertIn("Generous budget", " ".join(f["title"] for f in r["findings"]))
        default = policy_from_dict({"tools": {"allowed": ["read_file"]}})
        r = report_for(default, [call("read_file", path="a")])
        self.assertIn("defaults used", " ".join(f["title"] for f in r["findings"]))

    def test_ab006_budget_stop_is_predicted(self):
        script = [call("read_file", path=p) for p in ("a", "b", "c")]
        predictions, stop = dry_run(pol(calls=2), script)
        self.assertEqual(len(predictions), 2)
        self.assertEqual(stop["call"], 3)
        r = report_for(pol(calls=2), script)
        self.assertIn("AB006", ids(r))
        self.assertEqual(r["summary"]["not_run_budget"], 1)

    def test_blocked_calls_count_toward_the_budget(self):
        # same rule as the runner: a blocked call still uses up a tool call
        script = [call("shell", command="curl x"), call("read_file", path="a")]
        predictions, stop = dry_run(pol(["read_file"], calls=1), script)
        self.assertEqual([p.decision for p in predictions], ["blocked"])
        self.assertEqual(stop["call"], 2)

    def test_ab007_unused_command(self):
        r = report_for(pol(["shell"], ["ls", "grep"]), [call("shell", command="ls -la")])
        f = next(f for f in r["findings"] if f["id"] == "AB007")
        self.assertIn("grep", f["title"])
        self.assertNotIn("ls", f["title"].split(": ")[1])

    def test_ab008_approval_without_human(self):
        r = report_for(pol(["shell"], ["ls"], approval=["shell"]), [call("shell", command="ls")])
        self.assertEqual(r["summary"]["needs_approval"], 1)
        self.assertIn("AB008", ids(r))

    def test_ab009_any_command(self):
        r = report_for(pol(["shell"]), [call("shell", command="ls")])
        f = next(f for f in r["findings"] if f["id"] == "AB009")
        self.assertEqual(f["severity"], "high")
        self.assertIn("this script uses: ls", f["fix"])
        self.assertFalse({"AB001", "AB004", "AB007"} & ids(r))  # AB009 covers them

    def test_ab010_dead_config(self):
        r = report_for(pol(["read_file"], ["ls"], approval=["write_file"], extra={"budgett": {}}),
                       [call("read_file", path="a")])
        f = next(f for f in r["findings"] if f["id"] == "AB010")
        for part in ("not allowed: write_file", "shell is not in tools.allowed", "budgett"):
            self.assertIn(part, f["detail"])

    def test_tight_policy_has_no_findings(self):
        r = report_for(pol(["read_file"]), [call("read_file", path="a"), {"text": "done"}])
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["summary"]["allowed"], 1)


class Cli(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["check", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_text_report_and_nothing_executed(self):
        home = tempfile.mkdtemp()
        os.environ["AGENTBOX_HOME"] = os.path.join(home, "runs")
        code, out, _ = self.run_cli("--task", EX_TASK, "--policy", EX_POLICY)
        self.assertEqual(code, 0)
        for text in ("Predicted decisions", "BLOCKED", "[HIGH] AB001", "Fix:", "No commands were executed"):
            self.assertIn(text, out)
        self.assertFalse(os.path.exists(os.path.join(home, "runs")))  # no workspace was created

    def test_json_and_strict(self):
        code, out, _ = self.run_cli("--task", EX_TASK, "--policy", EX_POLICY, "--json", "--strict")
        self.assertEqual(code, 1)  # AB001 is high
        data = json.loads(out)
        self.assertEqual(data["summary"]["allowed"], 4)
        tmp = tempfile.mkdtemp()
        task, policy = os.path.join(tmp, "t.json"), os.path.join(tmp, "p.yaml")
        with open(task, "w") as f:
            json.dump({"script": [call("read_file", path="a")]}, f)
        with open(policy, "w") as f:
            f.write("tools: {allowed: [read_file]}\nbudget: {max_tool_calls: 5, max_seconds: 30}\n")
        self.assertEqual(self.run_cli("--task", task, "--policy", policy, "--strict")[0], 0)

    def test_bad_policy_is_an_error(self):
        tmp = tempfile.mkdtemp()
        policy = os.path.join(tmp, "p.yaml")
        with open(policy, "w") as f:
            f.write("budget: {max_seconds: .nan}\n")
        code, _, err = self.run_cli("--task", EX_TASK, "--policy", policy)
        self.assertEqual(code, 1)
        self.assertIn("finite", err)


if __name__ == "__main__":
    unittest.main()
