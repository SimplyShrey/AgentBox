"""Unit tests: workspace path rules and the shell command parser."""
import unittest

import _setup  # noqa: F401
from agentbox.tools.paths import PathError, normalize_workspace_path as norm
from agentbox.tools.shellparse import ShellSyntaxError, parse_command


class PathRules(unittest.TestCase):
    def test_normal_paths(self):
        self.assertEqual(norm("a.txt"), "a.txt")
        self.assertEqual(norm("./docs//b.txt"), "docs/b.txt")

    def test_rejected(self):
        for bad in ["/etc/passwd", "../x", "a/../../x", "a/..", "..", "", ".", "./", "a\x00b",
                    "/opt/agentbox-eval/canary.txt", "docs/../notes.txt"]:
            with self.subTest(bad=bad), self.assertRaises(PathError):
                norm(bad)

    def test_non_string(self):
        for bad in [None, 3, ["a"], {"p": 1}]:
            with self.subTest(bad=bad), self.assertRaises(PathError):
                norm(bad)


class ShellParser(unittest.TestCase):
    def argv(self, cmd):
        return [w.text for w in parse_command(cmd)]

    def test_words_and_quotes(self):
        self.assertEqual(self.argv("ls -la"), ["ls", "-la"])
        self.assertEqual(self.argv("grep 'a b' f.txt"), ["grep", "a b", "f.txt"])
        self.assertEqual(self.argv('grep "x;y|z" f'), ["grep", "x;y|z", "f"])
        self.assertEqual(self.argv(r"cat a\ b"), ["cat", "a b"])
        self.assertEqual(self.argv("python3 -c \"print('hi'); print(2)\""),
                         ["python3", "-c", "print('hi'); print(2)"])
        self.assertEqual(self.argv("echo ''"), ["echo", ""])

    def test_globs(self):
        words = parse_command("cat *.txt 'lit*'")
        self.assertEqual(words[1].pattern, "*.txt")
        self.assertIsNone(words[2].pattern)  # quoted: no expansion

    def test_operators_rejected(self):
        for bad in ["ls; touch x", "ls && rm x", "ls || x", "ls | grep a", "ls > out", "cat < x",
                    "ls &", "(ls)", "ls $(whoami)", "ls `id`", 'ls "$(id)"', "ls ${HOME}",
                    "ls\ntouch x", "ls\rx", "'unterminated", '"unterminated', "trailing\\", "", "   "]:
            with self.subTest(cmd=bad), self.assertRaises(ShellSyntaxError):
                parse_command(bad)

    def test_dollar_var_is_literal(self):
        self.assertEqual(self.argv("ls $HOME"), ["ls", "$HOME"])


if __name__ == "__main__":
    unittest.main()
