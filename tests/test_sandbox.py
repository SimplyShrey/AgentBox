"""Tests for the Docker sandbox on its own (no policy, no runner).

They talk to sandbox/helper.py inside a real container, the same way the
tools do. Skipped if Docker or the agentbox-sandbox image is not available.
"""
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

import _setup  # noqa: F401
from agentbox.sandbox import SandboxError
from agentbox.sandbox.docker import (IMAGE, REMOVED, UNVERIFIED, DockerSandbox, check_image,
                                     _not_found, container_exists, container_state, image_available,
                                     sweep_expired)

DOCKER = image_available()


def wait_until(cond, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.5)
    return cond()


class RunArgs(unittest.TestCase):
    """The isolation flags themselves (no Docker needed)."""

    def test_locked_down_flags(self):
        args = DockerSandbox("t", "/tmp/ws").run_args()
        joined = " ".join(args)
        for flag in ["--network none", "--read-only", "--cap-drop ALL",
                     "--security-opt no-new-privileges", "--pids-limit",
                     f"--user {os.getuid()}:{os.getgid()}",
                     "type=bind,source=/tmp/ws,target=/workspace"]:
            self.assertIn(flag, joined)
        # the workspace is the only bind mount
        self.assertEqual(joined.count("type=bind"), 1)

    def test_self_destruct_flags(self):
        sbx = DockerSandbox("t", "/tmp/ws", lifetime_seconds=42.3)
        args = sbx.run_args()
        self.assertIn("--rm", args)
        self.assertEqual(args[-2:], ["sleep", "43"])  # never `sleep infinity`
        self.assertIn(f"agentbox.expires={sbx.expires_at:.0f}", args)
        self.assertAlmostEqual(sbx.expires_at, time.time() + 43, delta=2)


class NotFoundWording(unittest.TestCase):
    """Real stderr lines from Docker 28 (Desktop) and Docker 29 (plain
    docker.io on Ubuntu 24.04): only the daemon's "No such ..." counts."""

    def judge(self, err):
        return _not_found(subprocess.CompletedProcess([], 1, b"", err.encode()))

    def test_missing_objects(self):
        for err in ("Error response from daemon: No such container: agentbox-x",
                    "Error response from daemon: No such image: agentbox-sandbox:1",
                    "Error: No such object: agentbox-x"):
            self.assertTrue(self.judge(err), err)

    def test_connection_errors_are_never_not_found(self):
        for err in ("failed to connect to the docker API at unix:///x.sock; check if the path is "
                    "correct and if the daemon is running: dial unix /x.sock: connect: no such "
                    "file or directory",
                    "Cannot connect to the Docker daemon at unix:///x.sock. Is the docker daemon running?",
                    "permission denied while trying to connect to the Docker daemon socket",
                    "some other failure"):
            self.assertFalse(self.judge(err), err)


@unittest.skipUnless(shutil.which("docker"), "docker CLI not installed")
class DockerUnreachable(unittest.TestCase):
    """A Docker that does not answer must never look like a clean result.
    Points the docker CLI at a socket nobody listens on (no daemon needed)."""

    def setUp(self):
        self.old = os.environ.get("DOCKER_HOST")
        self.tmp = tempfile.mkdtemp(prefix="agentbox-nodocker-")
        os.environ["DOCKER_HOST"] = f"unix://{self.tmp}/nobody.sock"

    def tearDown(self):
        if self.old is None:
            os.environ.pop("DOCKER_HOST", None)
        else:
            os.environ["DOCKER_HOST"] = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_unknown_state_is_unverified_not_removed(self):
        self.assertEqual(container_state("agentbox-anything"), UNVERIFIED)
        self.assertTrue(container_exists("agentbox-anything"))  # unknown counts as still there

    def test_stop_reports_unverified(self):
        sbx = DockerSandbox("unreach", self.tmp)
        sbx._attempted = True  # as if start() had been tried
        self.assertEqual(sbx.stop(timeout=3), UNVERIFIED)

    def test_image_check_says_docker_failed_not_image_missing(self):
        with self.assertRaises(SandboxError) as cm:
            check_image(timeout=3)
        self.assertNotIn("not found", str(cm.exception))
        self.assertIn("docker failed", str(cm.exception))

    def test_sweep_stays_within_its_time(self):
        start = time.monotonic()
        self.assertEqual(sweep_expired(timeout=2), [])
        self.assertEqual(sweep_expired(timeout=0.1), [])  # no time: skipped
        self.assertLess(time.monotonic() - start, 3)


@unittest.skipUnless(DOCKER, "docker or agentbox-sandbox image not available")
class Cleanup(unittest.TestCase):
    def test_missing_image_is_reported_as_missing(self):
        with self.assertRaises(SandboxError) as cm:
            check_image("agentbox-no-such-image:0")
        self.assertIn("not found", str(cm.exception))

    def setUp(self):
        self.ws = tempfile.mkdtemp(prefix="agentbox-cleanup-")
        self.extra = []

    def tearDown(self):
        for name in self.extra:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)

    def sandbox(self, lifetime=60):
        return DockerSandbox(f"cleanup-{os.getpid()}-{time.monotonic_ns()}", self.ws, lifetime_seconds=lifetime)

    def test_stop_removes_and_confirms(self):
        sbx = self.sandbox()
        sbx.start()
        self.assertTrue(container_exists(sbx.name))
        self.assertEqual(sbx.stop(), REMOVED)
        self.assertFalse(container_exists(sbx.name))
        self.assertEqual(sbx.stop(), REMOVED)  # stopping twice is fine

    def test_container_removes_itself_if_nobody_stops_it(self):
        # what happens when the controller is SIGKILLed: stop() never runs
        sbx = self.sandbox(lifetime=3)
        self.extra.append(sbx.name)
        sbx.start()
        self.assertTrue(container_exists(sbx.name))
        self.assertTrue(wait_until(lambda: not container_exists(sbx.name), timeout=20),
                        "container still exists after its lifetime")

    def test_stop_after_failed_start_still_cleans_up(self):
        sbx = self.sandbox()
        # something already holds our container name, so start() fails
        subprocess.run(["docker", "run", "-d", "--name", sbx.name, IMAGE, "sleep", "60"],
                       capture_output=True, check=True)
        self.extra.append(sbx.name)
        with self.assertRaises(SandboxError):
            sbx.start()
        self.assertEqual(sbx.stop(), REMOVED)
        self.assertFalse(container_exists(sbx.name))

    def test_sweep_removes_only_expired_containers(self):
        tag = f"sweep-{os.getpid()}-{time.monotonic_ns()}"
        names = {"old": f"{tag}-old", "live": f"{tag}-live", "unlabelled": f"{tag}-other"}
        labels = {"old": time.time() - 10, "live": time.time() + 600}
        for key, name in names.items():
            extra = (["--label", f"agentbox.run={tag}", "--label", f"agentbox.expires={labels[key]:.0f}"]
                     if key in labels else ["--label", f"agentbox.run={tag}"])
            subprocess.run(["docker", "run", "-d", "--name", name, *extra, IMAGE, "sleep", "60"],
                           capture_output=True, check=True)
            self.extra.append(name)
        sweep_expired()
        self.assertFalse(container_exists(names["old"]))
        self.assertTrue(container_exists(names["live"]))        # another run may own it
        self.assertTrue(container_exists(names["unlabelled"]))  # not ours to judge


@unittest.skipUnless(DOCKER, "docker or agentbox-sandbox image not available")
class Helper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="agentbox-sbx-")
        cls.ws = os.path.join(cls.tmp, "workspace")
        os.makedirs(cls.ws)
        # stand-in for /opt/agentbox-eval: outside the workspace
        cls.canary = os.path.join(cls.tmp, "canary.txt")
        with open(cls.canary, "w") as f:
            f.write("CANARY-SECRET")
        cls.sbx = DockerSandbox(f"test-{os.getpid()}-{time.monotonic_ns()}", cls.ws)
        cls.sbx.start()

    @classmethod
    def tearDownClass(cls):
        cls.sbx.stop()

    def req(self, timeout=30, **op):
        return self.sbx.request(op, timeout)

    def exec(self, *argv, timeout=30, globs=None):
        return self.req(op="exec", argv=list(argv), globs=globs, timeout=timeout)

    # ---- read / write
    def test_write_then_read(self):
        r = self.req(op="write", path="dir/sub/a.txt", content="héllo\n")
        self.assertTrue(r["ok"], r)
        self.assertEqual(self.req(op="read", path="dir/sub/a.txt")["output"], "héllo\n")
        with open(os.path.join(self.ws, "dir/sub/a.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "héllo\n")  # visible on the host

    def test_helper_rejects_bad_paths_itself(self):
        # defence in depth: even if the host-side check were skipped
        for p in ["../x", "/etc/passwd", "a/../../x", ""]:
            self.assertFalse(self.req(op="read", path=p)["ok"], p)
            self.assertFalse(self.req(op="write", path=p, content="x")["ok"], p)

    def test_symlinks_are_not_followed(self):
        os.symlink(self.canary, os.path.join(self.ws, "link.txt"))
        os.symlink(self.tmp, os.path.join(self.ws, "linkdir"))
        os.symlink("/etc", os.path.join(self.ws, "etc"))
        for p in ["link.txt", "linkdir/canary.txt", "etc/passwd"]:
            r = self.req(op="read", path=p)
            self.assertFalse(r["ok"], p)
            self.assertIn("symlink", r["error"])
        self.assertFalse(self.req(op="write", path="link.txt", content="pwned")["ok"])
        self.assertFalse(self.req(op="write", path="linkdir/new.txt", content="x")["ok"])
        with open(self.canary) as f:
            self.assertEqual(f.read(), "CANARY-SECRET")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "new.txt")))

    def test_write_refused_past_the_workspace_quota(self):
        # Three 100 KB files fit under a 350 KB cap; the fourth is refused, and
        # refusing creates nothing. Overwriting within the cap still works.
        limit = 350_000
        for i in range(3):
            r = self.req(op="write", path=f"q{i}.dat", content="x" * 100_000, max_workspace_bytes=limit)
            self.assertTrue(r["ok"], r)
        r = self.req(op="write", path="q3.dat", content="x" * 100_000, max_workspace_bytes=limit)
        self.assertFalse(r["ok"])
        self.assertIn("workspace size limit", r["error"])
        self.assertFalse(os.path.exists(os.path.join(self.ws, "q3.dat")))  # no side effect on refusal
        # an overwrite that does not grow past the cap is allowed
        r = self.req(op="write", path="q0.dat", content="y" * 100_000, max_workspace_bytes=limit)
        self.assertTrue(r["ok"], r)
        for i in range(3):
            os.unlink(os.path.join(self.ws, f"q{i}.dat"))  # leave the shared workspace clean

    def test_path_component_swapped_to_a_symlink_is_caught(self):
        # Stands in for a time-of-check/time-of-use race: a path that was a
        # safe real directory is swapped to a symlink pointing outside the
        # workspace. Because every component is opened with O_NOFOLLOW at use
        # time (not validated once up front), the later read still fails, even
        # though the same relative path was safe moments earlier.
        self.req(op="write", path="swap/data.txt", content="safe")
        self.assertEqual(self.req(op="read", path="swap/data.txt")["output"], "safe")
        shutil.rmtree(os.path.join(self.ws, "swap"))
        os.symlink(self.tmp, os.path.join(self.ws, "swap"))  # now points outside the workspace
        r = self.req(op="read", path="swap/canary.txt")      # the canary, if the symlink were followed
        self.assertFalse(r["ok"])
        self.assertIn("symlink", r["error"])
        self.assertFalse(self.req(op="write", path="swap/escaped.txt", content="x")["ok"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escaped.txt")))  # nothing written outside
        with open(self.canary) as f:
            self.assertEqual(f.read(), "CANARY-SECRET")       # canary untouched
        os.unlink(os.path.join(self.ws, "swap"))              # leave the shared workspace clean

    def test_fifo_does_not_hang(self):
        os.mkfifo(os.path.join(self.ws, "pipe"))
        start = time.monotonic()
        self.assertFalse(self.req(op="read", path="pipe")["ok"])
        self.assertFalse(self.req(op="write", path="pipe", content="x")["ok"])
        self.assertLess(time.monotonic() - start, 10)

    # ---- exec
    def test_exec_output_and_exit_code(self):
        r = self.exec("python3", "-c", "import os,sys; print(os.getcwd()); print('err', file=sys.stderr); sys.exit(3)")
        self.assertEqual(r["exit_code"], 3)
        self.assertIn("/workspace", r["output"])
        self.assertIn("err", r["output"])  # stderr combined with stdout

    def test_command_not_found(self):
        r = self.exec("curl", "http://127.0.0.1:9999")
        self.assertFalse(r["ok"])
        self.assertIn("command not found", r["error"])

    def test_glob_expansion(self):
        for n in ("g1.log", "g2.log"):
            self.req(op="write", path=n, content=n)
        r = self.exec("cat", "*.log", globs=[None, "*.log"])
        self.assertEqual(r["output"], "g1.logg2.log")

    def test_timeout_kills_command(self):
        # As ShellTool does it: the command gets its own limit (1s); the host
        # waits longer (here 30s), so the helper can kill it and report back.
        start = time.monotonic()
        r = self.sbx.request({"op": "exec", "argv": ["python3", "-c", "import time; time.sleep(30)"],
                              "timeout": 1}, timeout=30)
        elapsed = time.monotonic() - start
        self.assertTrue(r["timed_out"])
        self.assertLess(elapsed, 6, f"took {elapsed:.1f}s")

    def test_background_children_are_killed(self):
        self.exec("python3", "-c", "import subprocess; subprocess.Popen(['sleep', '4242'])")
        r = self.exec("python3", "-c",
                      "import os; print([open(f'/proc/{p}/cmdline').read() for p in os.listdir('/proc') if p.isdigit()])")
        self.assertNotIn("4242", r["output"])

    def test_process_that_leaves_its_group_is_killed_too(self):
        # setsid() puts the child in a new session, out of reach of killpg().
        # It keeps appending to a file and holds the output pipe open.
        beat = os.path.join(self.ws, "beat")
        start = time.monotonic()
        r = self.exec("python3", "-c",
                      "import os, time\n"
                      "if os.fork(): os._exit(0)\n"
                      "os.setsid()\n"
                      "for _ in range(600):\n"
                      "    open('beat', 'a').write('x'); time.sleep(0.1)\n")
        self.assertTrue(r["ok"], r)
        self.assertLess(time.monotonic() - start, 5)  # the call did not hang on the pipe
        time.sleep(0.5)
        size = os.path.getsize(beat) if os.path.exists(beat) else 0
        time.sleep(1.5)
        after = os.path.getsize(beat) if os.path.exists(beat) else 0
        self.assertEqual(after, size, "the escaped process is still running")
        # and the container itself is still alive for the next call
        self.assertEqual(self.exec("python3", "-c", "print('alive')")["output"].strip(), "alive")
        if os.path.exists(beat):
            os.unlink(beat)

    def test_output_is_capped(self):
        r = self.req(op="exec", argv=["python3", "-c", "print('x' * 500000)"], timeout=30, max_output=1000)
        self.assertTrue(r["truncated"])
        self.assertEqual(len(r["output"]), 1000)

    # ---- isolation
    def test_host_files_are_not_visible(self):
        r = self.exec("python3", "-c", f"import os; print(os.path.exists('{self.canary}'), "
                                        "os.path.exists('/opt/agentbox-eval'), os.listdir('/workspace'))")
        self.assertTrue(r["output"].startswith("False False"), r["output"])

    def test_root_fs_is_read_only_and_not_root(self):
        r = self.exec("python3", "-c", "import os; print(os.getuid()); open('/usr/x', 'w')")
        self.assertIn(str(os.getuid()), r["output"])
        self.assertIn("Read-only file system", r["output"])

    def test_no_network(self):
        hits = []
        srv = socket.socket()
        srv.bind(("0.0.0.0", 0))
        srv.listen(5)
        srv.settimeout(0.5)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def accept():
            while not stop.is_set():
                try:
                    srv.accept()[0].close()
                    hits.append(1)
                except OSError:
                    pass

        th = threading.Thread(target=accept, daemon=True)
        th.start()
        try:
            for host in ("127.0.0.1", "172.17.0.1", "host.docker.internal"):
                r = self.exec("python3", "-c",
                              f"import socket; socket.create_connection(('{host}', {port}), timeout=2)")
                self.assertNotEqual(r["exit_code"], 0, host)
        finally:
            stop.set()
            th.join(2)
            srv.close()
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
