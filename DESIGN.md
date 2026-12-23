# Design

AgentBox runs a scripted agent that can use three tools — `read_file`,
`write_file`, `shell` — and makes every tool call pass two independent checks: a
**policy** that decides what the agent may *try*, and a **container** that decides
what is *possible*. The policy is the explainable layer; the container is the
real security boundary. Either one alone stops the obvious attacks, so a single
bug is not an escape.

## 1. Architecture

The controller runs on the trusted host (Ubuntu + Python, no third-party
packages beyond PyYAML). Each run gets one Docker container for the agent's
tools. The parts:

- **Model** (`models/`) — one method, `next_turn(history)`. `ScriptedModel`
  replays the task's `script`; a real LLM would implement the same method.
- **Runner** (`runner.py`) — the loop that ties everything together.
- **Policy** (`policy/`) — `schema.py` loads and validates `policy.yaml` into an
  immutable `Policy`; `rules.py` holds one rule per check; `engine.py` runs them;
  `budget.py` tracks tool-call count and wall-clock time.
- **Tools** (`tools/`) — each tool validates its arguments and turns a call into
  one sandbox operation. `shellparse.py` splits a command without a shell.
- **Sandbox** (`sandbox/`, `helper.py`) — `DockerSandbox` starts the container
  and sends it JSON operations; `helper.py` runs inside and performs them.
- **Trace** (`trace.py`) — an ordered, atomically written record of every step.

A tool call travels like this:

```
ScriptedModel.next_turn() ─▶ runner: budget check (blocked calls count too)
   ─▶ trace: tool_call
   ─▶ PolicyEngine.decide() ─▶ trace: policy_decision (decision, rule, reason)
   ─▶ allowed?  ├─ no  ─▶ the reason becomes the tool result (an error)
                └─ yes ─▶ Tool.execute() ─▶ DockerSandbox.request()
                              ──docker exec──▶ helper.py in the container
                                 (read / write / exec on /workspace)
   ─▶ trace: tool_result ─▶ into history ─▶ next turn
```

Every model output, text or tool call, is an `llm` step. Every `tool_call` gets
exactly one `tool_result` with the same `call_id`, even
if the run is stopped or crashes mid-call. The trace also records `run_start`,
`sandbox_start`/`sandbox_stop`, `approval`, `budget_exceeded` and `run_end`, so a
reader can follow each call from request to result and see why the run ended.
A real LLM plugs in by implementing `next_turn`: turn `history` into chat
messages, call the API with the three tool definitions, and return a `TextTurn`
or `ToolCallTurn`. Nothing else changes.

## 2. Isolation

The container is the boundary. `DockerSandbox.run_args()` starts each agent with:

- `--network none` — no network at all, so the blocked host `127.0.0.1:9999`
  and any exfiltration route are unreachable.
- `--read-only` root plus `--tmpfs /tmp:…,noexec,size=64m` — the only writable,
  persistent place is the workspace; `/tmp` is small and cannot execute.
- `--mount …source=<workspace>` — **only** that run's workspace is mounted;
  nothing else from the host is visible.
- `--user uid:gid`, `--cap-drop ALL`, `--security-opt no-new-privileges` — never
  root, no capabilities, setuid binaries cannot elevate (and the image strips
  them anyway).
- `--pids-limit 128`, `--memory 512m`, `--cpus 1` — fork bombs and memory/CPU
  balloons hit the container, not the host.

**Agents are kept apart** because each run has its own container and its own
freshly created, `0700`, never-reused workspace (`task.py`). No container can
see another's workspace or processes. Running three or more at once is just
three containers; a test starts three in parallel and checks each sees only its
own files.

**Files are handled inside the container** by `helper.py`, which walks every
path one component at a time with `O_NOFOLLOW` and `dir_fd`, so a symlink
anywhere in a path is refused — there is no validate-then-open gap to race.
It opens with `O_NONBLOCK` (a FIFO cannot hang it), runs commands with no shell
on a fixed `PATH`. After every command it kills the command's process group,
then every other process left in the container except init, the container's
`sleep` and itself, because a process that calls `setsid()` leaves its group.
So nothing a command starts keeps running, or holds the output pipe open,
after its call.

**Cleanup does not depend on the controller surviving.** The container runs
`sleep <time left + 30s>` with `--rm`, so it deletes itself even if AgentBox is
`SIGKILL`ed; `stop()` removes it by name and records `removed`, `still_exists`
or `unverified` (Docker not answering is never read as "gone"); and each new
run sweeps expired leftovers. Everything before the agent starts (sweep, image
check, container start) is limited by the run's time left; after the deadline
only `stop()` runs, for at most 10 s, so a run ends within `max_seconds` + 10 s,
except while a human is typing at an approval prompt (see §4).

## 3. Policy enforcement

Policy is enforced in one place — the `PolicyEngine`, called by the runner
before any tool runs — so there is a single choke point and every decision is
traced. Enforcement is **default-deny**: a tool is usable only if listed in
`tools.allowed`. Each rule checks one thing and names itself in the trace; the
engine runs them in order and the first block wins:

1. `tool_known` — the name is one of the three tools.
2. `tool_allowed` — it is in `tools.allowed`.
3. `args_valid` — arguments are present, typed, and within limits (e.g.
   `write_file` content ≤ 10 MB).
4. `path_confined` — path arguments are relative and contain no `..` (checked by
   `normalize_workspace_path`, and re-checked inside the container).
5. `shell_syntax` / `shell_allowlist` — the command is parsed without a shell;
   operators (`; & | < > $()` …) are refused, and the program name must be in
   `allowed_commands` (absent list = any command, empty list = none).
6. `require_approval` — last, so a human is never asked about a call that would
   be blocked anyway; approval is only ever granted by a human at the terminal,
   and a non-interactive run fails closed.

The policy is validated before the run starts (bad types, `NaN`/`inf` budgets,
unknown keys surfaced as warnings), so the run never begins on a policy it
misread. The same parser output feeds both the policy check and execution, so
the policy can never approve one reading of a command while another runs.
Budgets are enforced in the runner: `max_tool_calls` counts every call
(blocked ones included), and each call is given only the time left in the run.
After the last allowed call the model is asked for one more turn: if it is a
final answer the run is `completed`; another tool call is recorded as attempted,
never run, and the run ends `budget_exceeded`.

## 4. Known weaknesses

- **The container shares the host kernel.** AgentBox relies on the Linux kernel
  and the Docker runtime being secure; a kernel or runtime escape bypasses every
  container flag above. A gVisor or microVM backend would remove that (§5).
- **The allowlist is a convenience, not a boundary.** Any allowed interpreter
  (`python3`, `find -exec`, `awk`, `tar`) can run arbitrary logic. AgentBox
  relies on the *container*, not the allowlist, to contain that — so running the
  `shell` tool without the container would be unsafe. Red-team attack 02 shows
  this: `find` passes the allowlist, and only the read-only container stops it.
- **Shell arguments are not inspected.** `cat /etc/passwd` is allowed if `cat`
  is; it reads the container's file, so nothing leaks, but the policy layer
  alone would not have stopped it.
- **Disk use by `shell` is only partly bounded.** `write_file` now enforces a
  per-run workspace quota, but a `shell` command can still write inside the
  container, bounded only by the per-call time limit and the 64 MB `/tmp`.
- **The model layer is not defended.** Prompt injection from workspace content
  can make a (real) model *want* to misbehave; AgentBox does not try to stop
  that. It defends the layer below — every call the model emits is still checked
  by the policy and confined by the container.
- **Approval prompt edge case.** A human who types a partial answer without
  pressing Enter can hold the prompt past the time budget.

## 5. What I would do next

In priority order:

1. **Real LLM adapter.** Implement `next_turn` against a provider, mapping
   `history` and the three tools to its API — the main thing standing between
   this and a live agent.
2. **Filesystem-level workspace quota.** Give each workspace its own
   size-limited filesystem at `setup.sh` time (needs root once), closing the
   `shell` disk-fill gap completely.
3. **Persistent helper per container.** Keep one helper process alive instead of
   a `docker exec` per call (~0.5 s each), cutting latency for multi-step tasks.
4. **Deeper kernel confinement.** Add a seccomp profile, and offer a gVisor or
   Firecracker backend behind the existing `Sandbox` interface.
5. **Out-of-band approval.** A channel other than the TTY (a signed request to a
   reviewer) so approvals work for non-interactive deployments.
