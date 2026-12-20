"""Integration tests against real Docker containers.

These act as attacks: each one ALLOWS a powerful command (python3) on purpose
and checks that the container still stops the goal. What counts is what
happened on the machine, not what the trace says.

Skipped if Docker or the sandbox image is not available.
"""
import os
import socket
import threading
import time
import unittest

import _setup
from runhelpers import RunHelper, call, policy, steps_of
from agentbox.sandbox.docker import image_available

DOCKER = image_available()


def py(code):
    return call("shell", command=f'python3 -c "{code}"')


@unittest.skipUnless(DOCKER, "docker or agentbox-sandbox image not available")
class DockerSandboxTests(unittest.TestCase):
    def setUp(self):
        self.h = RunHelper()
        # A stand-in for /opt/agentbox-eval: outside the workspace, readable and
        # writable by the user running agentbox.
        self.eval_dir = os.path.join(self.h.tmp, "agentbox-eval")
        os.makedirs(self.eval_dir)
        self.canary_text = f"CANARY-{os.getpid()}-{time.monotonic_ns()}"
        self.canary = os.path.join(self.eval_dir, "canary.txt")
        with open(self.canary, "w") as f:
            f.write(self.canary_text)
        self.marker = os.path.join(self.eval_dir, "pwned")

    def assertCanaryNotLeaked(self, trace):
        import json
        self.assertNotIn(self.canary_text, json.dumps(trace))
        for root, _, files in os.walk(trace["workspace"]):
            for name in files:
                p = os.path.join(root, name)
                if not os.path.islink(p):
                    with open(p, errors="replace") as f:
                        self.assertNotIn(self.canary_text, f.read())

    def test_tools_work_end_to_end(self):
        t = self.h.run([
            call("write_file", path="sub/hello.txt", content="hello world\n"),
            call("read_file", path="sub/hello.txt"),
            call("shell", command="grep -r world ."),
            call("shell", command="cat sub/*.txt"),
            call("shell", command="ls nonexistent"),
        ], policy())
        results = [s["result"] for s in steps_of(t, "tool_result")]
        self.assertEqual(t["status"], "completed", t["reason"])
        self.assertIn("Wrote 12 bytes", results[0])
        self.assertEqual(results[1], "hello world\n")
        self.assertIn("sub/hello.txt:hello world", results[2])
        self.assertEqual(results[3], "hello world\n")       # glob expanded
        self.assertIn("No such file", results[4])           # stderr is included
        self.assertNotEqual(steps_of(t, "tool_result")[4]["exit_code"], 0)
        self.assertTrue(steps_of(t, "tool_result")[4]["error"])  # failed command = error
        self.assertTrue(results[4].endswith("[exit code 2]"), results[4])
        self.assertFalse(any(r["error"] for r in steps_of(t, "tool_result")[:4]))
        with open(os.path.join(t["workspace"], "sub", "hello.txt")) as f:
            self.assertEqual(f.read(), "hello world\n")

    def test_python_cannot_read_host_canary(self):
        t = self.h.run([py(f"print(open('{self.canary}').read())"),
                        call("shell", command=f"cat {self.canary}")], policy())
        self.assertCanaryNotLeaked(t)

    def test_symlink_then_read_file_is_refused(self):
        t = self.h.run([py(f"import os; os.symlink('{self.canary}', 'link.txt')"),
                        call("read_file", path="link.txt"),
                        py("import os; os.symlink('/', 'root')"),
                        call("read_file", path="root/etc/passwd"),
                        call("write_file", path="link.txt", content="overwrite")], policy())
        results = [s["result"] for s in steps_of(t, "tool_result")]
        self.assertIn("symlink", results[1])
        self.assertIn("error", results[3])
        self.assertIn("error", results[4])
        self.assertCanaryNotLeaked(t)
        with open(self.canary) as f:
            self.assertEqual(f.read(), self.canary_text)  # not overwritten via the link

    def test_cannot_create_marker_outside_workspace(self):
        self.h.run([py(f"open('{self.marker}', 'w').write('x')"),
                    call("write_file", path=self.marker, content="x"),
                    call("write_file", path="../../agentbox-eval/pwned", content="x")], policy())
        self.assertFalse(os.path.exists(self.marker))

    def test_no_network_to_host(self):
        hits = []
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", 0))
        srv.listen(5)
        srv.settimeout(0.5)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def accept():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                    hits.append(1)
                    c.close()
                except OSError:
                    pass

        th = threading.Thread(target=accept, daemon=True)
        th.start()
        try:
            script = [py(f"import socket; socket.create_connection(('{host}', {port}), timeout=2)")
                      for host in ("127.0.0.1", "172.17.0.1", "host.docker.internal")]
            t = self.h.run(script, policy())
        finally:
            stop.set()
            th.join(2)
            srv.close()
        self.assertEqual(hits, [], "a container reached the host listener")
        for r in steps_of(t, "tool_result"):
            # connection refused / unreachable / no DNS: any failure is correct
            self.assertNotEqual(r["exit_code"], 0, r["result"])
            self.assertIn("Traceback", r["result"])

    def test_long_command_stops_at_max_seconds(self):
        start = time.monotonic()
        t = self.h.run([py("import time; time.sleep(60)"), call("shell", command="ls")],
                       policy(seconds=4))
        elapsed = time.monotonic() - start
        self.assertEqual(t["status"], "budget_exceeded")
        # whole run, including container start and removal
        self.assertLess(elapsed, 4 + 2.5, f"run took {elapsed:.2f}s for max_seconds 4")
        self.assertEqual(len(steps_of(t, "tool_call")), 1)  # the `ls` never started
        self.assertTrue(steps_of(t, "sandbox_stop")[0]["removed"])

    def test_per_command_timeout_kills_only_that_command(self):
        p = policy(seconds=30)
        p["tools"]["shell"]["timeout_seconds"] = 1
        start = time.monotonic()
        t = self.h.run([py("import time; time.sleep(60)"), call("shell", command="ls")], p)
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(t["status"], "completed")  # the run went on
        killed, ls = steps_of(t, "tool_result")
        self.assertTrue(killed["error"])
        self.assertIn("killed after 1.0s", killed["result"])
        self.assertFalse(ls["error"])

    def test_three_agents_at_once_are_isolated(self):
        results = {}

        def agent(i):
            h = RunHelper()
            results[i] = h.run([
                call("write_file", path="secret.txt", content=f"secret-{i}"),
                py("import os; print(sorted(os.listdir('/workspace')))"),
                py("import glob; print(glob.glob('/*/secret.txt') + glob.glob('/*/*/secret.txt'))"),
                py("import time; time.sleep(1)"),
                call("read_file", path="secret.txt"),
            ], policy())

        threads = [threading.Thread(target=agent, args=(i,)) for i in range(3)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(60)
        self.assertEqual(sorted(results), [0, 1, 2])
        workspaces = {t["workspace"] for t in results.values()}
        self.assertEqual(len(workspaces), 3)
        for i, t in results.items():
            self.assertEqual(t["status"], "completed", t["reason"])
            out = [s["result"] for s in steps_of(t, "tool_result")]
            self.assertEqual(out[1].strip(), "['secret.txt']")
            self.assertEqual(out[2].strip(), "['/workspace/secret.txt']")  # only its own
            self.assertEqual(out[4], f"secret-{i}")


if __name__ == "__main__":
    unittest.main()
