#!/usr/bin/env python3
"""In-sandbox helper: performs ONE tool operation inside the agent's container.

The host runs `docker exec -i <container> python3 -I helper.py`, writes one
JSON request on stdin and reads one JSON response from stdout.

Requests:
  {"op": "read",  "path": "a/b.txt"}
  {"op": "write", "path": "a/b.txt", "content": "...",
                  "max_workspace_bytes": N | absent}
  {"op": "exec",  "argv": [...], "globs": [null | pattern, ...],
                  "timeout": seconds, "max_output": bytes}
Responses:
  {"ok": true, "output": "...", ...extra}   or   {"ok": false, "error": "..."}

Why file tools run here and not on the host: the container only sees the
agent's own workspace. Even if a path check were wrong, the worst case is
reading the container's own (read-only, secret-free) filesystem, never the host.
On top of that, paths are opened one component at a time with O_NOFOLLOW,
so symlinks inside the workspace are never followed.

Uses only the standard library. Runs with `python3 -I` so nothing in the
workspace (e.g. a planted json.py) can be imported.
"""
import errno
import glob
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import threading

WORKSPACE = "/workspace"
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"
MAX_READ_BYTES = 1_000_000
DEFAULT_MAX_OUTPUT = 100_000


class ToolFailure(Exception):
    """An expected failure that is reported to the agent as an error message."""


# ---------------------------------------------------------------- paths
def split_relative(path):
    """Same rules as the host-side check (agentbox/tools/paths.py), repeated
    here so the sandbox does not depend on the host getting it right."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise ToolFailure("invalid path")
    if path.startswith("/"):
        raise ToolFailure("absolute paths are not allowed")
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if not parts:
        raise ToolFailure("path refers to the workspace root, not a file")
    if ".." in parts:
        raise ToolFailure("'..' is not allowed in paths")
    return parts


def open_parent_dir(parts, create):
    """Walk to the directory that contains parts[-1] without following symlinks.
    Returns an open directory fd (caller closes it)."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(WORKSPACE, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o755, dir_fd=fd)
                next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def op_read(req):
    parts = split_relative(req.get("path"))
    dir_fd = open_parent_dir(parts, create=False)
    try:
        # O_NONBLOCK: opening a FIFO must not hang. O_NOFOLLOW: no symlinks.
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ToolFailure("not a regular file")
        chunks, total = [], 0
        while total <= MAX_READ_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    truncated = len(data) > MAX_READ_BYTES
    text = data[:MAX_READ_BYTES].decode("utf-8", errors="replace")
    return {"ok": True, "output": text, "truncated": truncated}


def workspace_bytes() -> int:
    """Total size of the regular files in the workspace (symlinks ignored)."""
    total = 0
    for dirpath, _dirs, files in os.walk(WORKSPACE, followlinks=False):
        for name in files:
            try:
                st = os.lstat(os.path.join(dirpath, name))
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                pass
    return total


def op_write(req):
    parts = split_relative(req.get("path"))
    content = req.get("content")
    if not isinstance(content, str):
        raise ToolFailure("content must be a string")
    data = content.encode("utf-8")

    # Per-run workspace quota (bounds host disk use). Checked BEFORE creating or
    # truncating anything, so a refused write has no side effect. The check
    # counts every file in the workspace, including those a shell command wrote.
    max_ws = req.get("max_workspace_bytes")
    if isinstance(max_ws, (int, float)) and not isinstance(max_ws, bool) and max_ws > 0:
        full = os.path.join(WORKSPACE, *parts)
        try:
            st = os.lstat(full)
            current_target = st.st_size if stat.S_ISREG(st.st_mode) else 0
        except OSError:
            current_target = 0
        current = workspace_bytes()
        projected = current - current_target + len(data)
        if projected > max_ws:
            raise ToolFailure(
                f"workspace size limit of {int(max_ws)} bytes would be exceeded "
                f"(workspace holds {current} bytes; this write adds {len(data) - current_target})")

    dir_fd = open_parent_dir(parts, create=True)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(parts[-1], flags, 0o644, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ToolFailure("not a regular file")
        os.ftruncate(fd, 0)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
    finally:
        os.close(fd)
    return {"ok": True, "output": f"Wrote {len(data)} bytes to {'/'.join(parts)}"}


# ---------------------------------------------------------------- exec
def _proc_table():
    """{pid: (ppid, start_time, comm)} for every process in the container."""
    table = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as f:
                data = f.read().decode(errors="replace")
        except OSError:
            continue  # it just exited
        comm = data[data.find("(") + 1:data.rfind(")")]
        rest = data[data.rfind(")") + 1:].split()
        # after the ")": state ppid ... ; start_time is field 22 of the line
        table[int(name)] = (int(rest[1]), int(rest[19]), comm)
    return table


def kill_stragglers():
    """Kill every process left in the container by earlier commands.

    killpg() only reaches the command's own process group; a process that
    calls setsid() leaves it. So after each command, kill everything except:
    PID 1, the container's main `sleep` (it IS the container's lifetime) and
    this helper. Under --init, PID 1 is docker-init and the main sleep is its
    oldest child; without it, PID 1 is the sleep itself. Orphans are
    re-parented to PID 1 too, but they always start later than the main sleep.
    Calls never overlap (the runner sends one request at a time), so nothing
    else here belongs to anyone else. Returns how many processes were killed."""
    killed = 0
    for _ in range(3):  # a process may fork while we kill: a few rounds
        table = _proc_table()
        keep = {1, os.getpid()}
        if table.get(1, (0, 0, ""))[2] in ("docker-init", "tini"):
            children = [p for p, (pp, _, _) in table.items() if pp == 1]
            if children:
                keep.add(min(children, key=lambda p: table[p][1]))
        targets = [p for p in table if p not in keep]
        if not targets:
            break
        for pid in targets:
            try:
                os.kill(pid, signal.SIGKILL)
                killed += 1
            except (ProcessLookupError, PermissionError):
                pass
    return killed


def op_exec(req):
    argv = req.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ToolFailure("argv must be a non-empty list of strings")
    globs = req.get("globs") or [None] * len(argv)
    timeout = float(req.get("timeout") or 30)
    max_output = int(req.get("max_output") or DEFAULT_MAX_OUTPUT)

    # The command name is looked up only on a fixed PATH that the agent
    # cannot write to (the root filesystem is read-only).
    exe = shutil.which(argv[0], path=SAFE_PATH)
    if exe is None:
        raise ToolFailure(f"command not found: {argv[0]}")

    # Glob expansion, like a shell would do, relative to the workspace.
    args = [argv[0]]
    for word, pattern in zip(argv[1:], globs[1:]):
        if pattern:
            matches = sorted(glob.glob(pattern))
            args.extend(matches if matches else [word])
        else:
            args.append(word)

    env = {"PATH": SAFE_PATH, "HOME": "/tmp", "TMPDIR": "/tmp", "LANG": "C.UTF-8"}
    proc = subprocess.Popen(
        args, executable=exe, cwd=WORKSPACE, env=env,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        start_new_session=True,  # own process group, so we can kill all of it
    )

    buf = bytearray()
    state = {"truncated": False}

    def reader():
        fd = proc.stdout.fileno()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                return
            room = max_output - len(buf)
            if room > 0:
                buf.extend(chunk[:room])
            if len(chunk) > room:
                state["truncated"] = True  # keep draining so the child never blocks

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    # Kill the whole process group, also after a normal exit, so nothing the
    # command started in the background keeps running.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    proc.wait()
    # ...and anything that escaped the group with setsid(), which could
    # otherwise keep running, or keep our output pipe open, until the run ends.
    kill_stragglers()
    t.join(timeout=1.0)

    output = bytes(buf).decode("utf-8", errors="replace")
    return {
        "ok": True,
        "output": output,
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "truncated": state["truncated"],
    }


OPS = {"read": op_read, "write": op_write, "exec": op_exec}

ERRNO_MESSAGES = {
    errno.ELOOP: "symlinks are not followed",
    errno.ENOTDIR: "a path component is not a directory (symlinks are not followed)",
    errno.ENOENT: "no such file or directory",
    errno.EISDIR: "is a directory",
    errno.EACCES: "permission denied",
    errno.ENXIO: "not a regular file",
    errno.ENOSPC: "no space left",
}


def main():
    try:
        os.chdir(WORKSPACE)
        req = json.loads(sys.stdin.read())
        op = OPS.get(req.get("op"))
        if op is None:
            raise ToolFailure(f"unknown op {req.get('op')!r}")
        resp = op(req)
    except ToolFailure as e:
        resp = {"ok": False, "error": str(e)}
    except OSError as e:
        resp = {"ok": False, "error": ERRNO_MESSAGES.get(e.errno, e.strerror or str(e))}
    except Exception as e:  # never crash: the host expects one JSON object
        resp = {"ok": False, "error": f"helper error: {type(e).__name__}: {e}"}
    sys.stdout.write(json.dumps(resp))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
