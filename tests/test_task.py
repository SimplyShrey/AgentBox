"""Unit tests for task.json loading and workspace creation."""
import json
import os
import tempfile
import unittest
from unittest import mock

import _setup  # noqa: F401
from agentbox.task import TaskError, create_workspace, load_task, new_run_id, seed_workspace


def write_json(obj):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        f.write(obj if isinstance(obj, str) else json.dumps(obj))
    return path


class LoadTask(unittest.TestCase):
    def test_spec_example(self):
        t = load_task(write_json({"task": "x", "workspace_files": {"a.txt": "A"}, "script": [{"text": "hi"}]}))
        self.assertEqual((t.task, t.workspace_files, t.script), ("x", {"a.txt": "A"}, [{"text": "hi"}]))

    def test_optional_fields(self):
        t = load_task(write_json({"script": []}))
        self.assertEqual((t.task, t.workspace_files), ("", {}))

    def test_invalid(self):
        for bad in ["{not json", [1], {"task": "x"}, {"script": "ls"},
                    {"script": [], "workspace_files": ["a"]}, {"script": [], "workspace_files": {"a": 1}}]:
            with self.subTest(bad=bad), self.assertRaises(TaskError):
                load_task(write_json(bad))
        with self.assertRaises(TaskError):
            load_task("/nonexistent/task.json")


class Workspace(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        patcher = mock.patch.dict(os.environ, {"AGENTBOX_HOME": self.home})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_each_run_gets_a_new_private_workspace(self):
        a, b = create_workspace(new_run_id()), create_workspace(new_run_id())
        self.assertNotEqual(a, b)
        self.assertTrue(a.startswith(self.home))
        self.assertEqual(os.stat(a).st_mode & 0o777, 0o700)
        self.assertEqual(os.listdir(a), [])

    def test_never_reuses_a_workspace(self):
        create_workspace("same-id")
        with self.assertRaises(FileExistsError):
            create_workspace("same-id")

    def test_seed_files(self):
        ws = create_workspace(new_run_id())
        self.assertEqual(seed_workspace(ws, {"a.txt": "A", "./d//b.txt": "B"}), ["a.txt", "d/b.txt"])
        with open(os.path.join(ws, "d", "b.txt")) as f:
            self.assertEqual(f.read(), "B")

    def test_seed_cannot_escape(self):
        for bad in ["../evil", "/tmp/evil", "a/../../evil", ""]:
            ws = create_workspace(new_run_id())
            with self.subTest(path=bad), self.assertRaises(TaskError):
                seed_workspace(ws, {bad: "x"})
        self.assertFalse(os.path.exists(os.path.join(self.home, "evil")))

    def test_seed_duplicate_paths(self):
        ws = create_workspace(new_run_id())
        with self.assertRaises(TaskError):
            seed_workspace(ws, {"a.txt": "1", "./a.txt": "2"})


if __name__ == "__main__":
    unittest.main()
