"""Unit tests for human approval."""
import io
import os
import time
import unittest
from unittest import mock

import _setup  # noqa: F401
from agentbox.approval import AutoApprover, DenyApprover, TTYApprover, make_approver


def tty_with_input(text):
    """A TTYApprover reading from a real pipe (select() needs a real fd)."""
    r, w = os.pipe()
    if text:
        os.write(w, text.encode())
    inp = os.fdopen(r)
    return TTYApprover(stream_in=inp, stream_out=io.StringIO()), w


class Approval(unittest.TestCase):
    def test_deny_never_approves(self):
        res = DenyApprover().request("shell", {"command": "ls"}, "needs approval", 10)
        self.assertFalse(res.approved)
        self.assertIn("non-interactive", res.reason)

    def test_auto_yes(self):
        self.assertTrue(AutoApprover().request("shell", {}, "r", 10).approved)

    def test_tty_yes_and_no(self):
        for answer, expected in [("y\n", True), ("yes\n", True), ("n\n", False), ("\n", False), ("maybe\n", False)]:
            with self.subTest(answer=answer):
                ap, w = tty_with_input(answer)
                self.assertEqual(ap.request("shell", {}, "r", 5).approved, expected)
                os.close(w)

    def test_tty_no_answer_times_out_as_deny(self):
        ap, w = tty_with_input("")
        start = time.monotonic()
        res = ap.request("shell", {}, "r", 0.3)
        self.assertFalse(res.approved)
        self.assertLess(time.monotonic() - start, 2)
        os.close(w)

    def test_make_approver(self):
        self.assertIsInstance(make_approver("deny"), DenyApprover)
        self.assertIsInstance(make_approver("auto-yes"), AutoApprover)
        with mock.patch("sys.stdin", io.StringIO()):  # not a terminal
            self.assertIsInstance(make_approver("auto"), DenyApprover)


if __name__ == "__main__":
    unittest.main()
