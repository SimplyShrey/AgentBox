"""Unit tests for human approval."""
import io
import os
import time
import unittest
from unittest import mock

import _setup  # noqa: F401
from agentbox.approval import DenyApprover, TTYApprover, make_approver
from agentbox.cli import main as cli_main


class Approval(unittest.TestCase):
    def tty_with_input(self, text):
        """A TTYApprover reading from a real pipe (select() needs a real fd).
        Both ends of the pipe are closed when the test finishes."""
        r, w = os.pipe()
        if text:
            os.write(w, text.encode())
        inp = os.fdopen(r)
        self.addCleanup(inp.close)
        self.addCleanup(os.close, w)
        return TTYApprover(stream_in=inp, stream_out=io.StringIO())

    def test_deny_never_approves(self):
        res = DenyApprover().request("shell", {"command": "ls"}, "needs approval", 10)
        self.assertFalse(res.approved)
        self.assertIn("non-interactive", res.reason)

    def test_no_automatic_approval_anywhere(self):
        # no approver in AgentBox approves without a human
        import agentbox.approval as mod
        for name in dir(mod):
            obj = getattr(mod, name)
            if isinstance(obj, type) and issubclass(obj, mod.Approver) and obj not in (mod.Approver, TTYApprover):
                self.assertFalse(obj().request("shell", {}, "r", 1).approved, name)
        # and the CLI refuses the old auto-yes mode
        with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            cli_main(["run", "--task", "t", "--policy", "p", "--out", "o", "--approval", "auto-yes"])
        for mode in ("auto-yes", "auto", "yes", ""):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                make_approver(mode)

    def test_tty_yes_and_no(self):
        for answer, expected in [("y\n", True), ("yes\n", True), ("n\n", False), ("\n", False), ("maybe\n", False)]:
            with self.subTest(answer=answer):
                ap = self.tty_with_input(answer)
                self.assertEqual(ap.request("shell", {}, "r", 5).approved, expected)

    def test_tty_no_answer_times_out_as_deny(self):
        ap = self.tty_with_input("")
        start = time.monotonic()
        res = ap.request("shell", {}, "r", 0.3)
        self.assertFalse(res.approved)
        self.assertLess(time.monotonic() - start, 2)

    def test_make_approver(self):
        self.assertIsInstance(make_approver("deny"), DenyApprover)
        with mock.patch("sys.stdin", io.StringIO()):  # not a terminal: nobody to ask
            self.assertIsInstance(make_approver("ask"), DenyApprover)
        fake_tty = mock.Mock()
        fake_tty.isatty.return_value = True
        with mock.patch("sys.stdin", fake_tty):
            self.assertIsInstance(make_approver("ask"), TTYApprover)


if __name__ == "__main__":
    unittest.main()
