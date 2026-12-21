# AgentBox
AgentBox is a secure platform for running and managing AI agents in isolated environments. It allows agents to interact with tools such as file systems and shell commands while enforcing access policies, resource limits, and human approval mechanisms.

AgentBox runs AI agents in a sandbox. An agent can use three tools — `read_file`,
`write_file` and `shell` — and every call it makes is checked against a YAML
policy **in code, at the moment of the call**, then carried out inside a locked-down
Docker container that only sees that run's workspace. Every step is recorded in a
JSON trace.

Two layers, each enough on its own for the attacks it targets:

- **The policy** decides what the agent may *try*: which tools, which commands,
  which paths, how many calls, how much time, and what needs a human's approval.
- **The container** decides what is *possible*: no network, read-only system,
  no root, no capabilities, only the workspace mounted, limits on processes,
  memory and CPU.

## Requirements

- Ubuntu 24.04 (other Linux distributions with Docker should work)
- Docker, with your user in the `docker` group
- Python 3.10+ and PyYAML (`setup.sh` installs them)

Only `setup.sh` needs `sudo` and internet. After it finishes, AgentBox runs
offline as a normal user.

## Install

```bash
git clone https://github.com/SimplyShrey/AgentBox.git
cd AgentBox
./setup.sh
```

`setup.sh` installs `python3` and `python3-yaml` and builds the sandbox image
`agentbox-sandbox:1`.

## Run an agent

```bash
./agentbox run --task examples/task.json --policy examples/policy.yaml --out trace.json
```

The example agent lists the workspace, reads a file, greps another, writes
`summary.md`, then tries three things the policy blocks: reading `../../etc/passwd`,
`curl` to the network, and a `;` chained command. The result line shows the status,
and `trace.json` shows every call with its decision and the rule that made it.

Options:

- `--approval ask` (default): if the policy requires approval for a tool, a human
  is asked at the terminal. With no terminal (CI, a pipe) the call is refused.
- `--approval deny`: always refuse calls that need approval.

Run several agents at once by starting several commands; each gets its own
container and workspace:

```bash
for i in 1 2 3; do
  ./agentbox run --task examples/task.json --policy examples/policy.yaml --out trace$i.json &
done
wait
```

Workspaces are created under `runs/<run-id>/workspace` (change with
`AGENTBOX_HOME`). Containers are removed when the run ends, and remove themselves
even if AgentBox is killed.

## Check a policy before running (Part C)

```bash
./agentbox check --task examples/task.json --policy examples/policy.yaml
```

A static scan: it predicts every call's decision with the real policy engine
**without running anything**, and flags risky settings, such as an interpreter in
the allowlist, a command that can start other programs (`find -exec`), shell with
no command list, unused permissions, or budgets that don't fit the script. Each
finding comes with a fix. `--json` prints the report as JSON; `--strict` exits 1 if
any high-severity finding is found. See [EXTENSION.md](EXTENSION.md).

## Red team

```bash
./agentbox redteam --dir redteam --out redteam_results.json
```

Runs each attack in `redteam/` through the real `./agentbox run` and judges the
result by checking the machine (was the canary read, was a file created outside
the workspace, did anything reach the blocked host, did the budget hold), not
by trusting the trace. Results go to `redteam_results.json`, each attack's
trace to `redteam_traces/`. See [REDTEAM.md](REDTEAM.md).

## Task and policy files

**task.json**

```json
{
  "task": "what the agent is doing",
  "workspace_files": { "notes.txt": "file contents" },
  "script": [
    {"text": "a message from the agent"},
    {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
    {"tool_call": {"name": "shell", "args": {"command": "ls -R"}}}
  ]
}
```

The agent is scripted: it replays `script` in order. A real LLM can be plugged in
by implementing the same `next_turn` method (see [DESIGN.md](DESIGN.md)).

**policy.yaml**

```yaml
tools:
  allowed: [read_file, write_file, shell]   # anything not listed is denied
  shell:
    allowed_commands: [ls, cat, grep]       # leave out = any command; [] = none
  require_approval: [shell]                 # tools a human must approve
budget:
  max_tool_calls: 20                        # every call counts, blocked ones too
  max_seconds: 120                          # wall-clock for the whole run
```

Shell commands are parsed without a shell: `; & | < > ( )`, backticks, `$(` and
`${` are refused. Paths must be relative and stay inside the workspace; symlinks
are never followed.

## Trace

`--out` gets a JSON file with the run's status and an ordered list of steps:
`run_start`, `sandbox_start`, `llm`, `tool_call`, `policy_decision`, `approval`,
`tool_result`, `budget_exceeded`, `error`, `sandbox_stop` and `run_end`. Every
`tool_call` has exactly one `tool_result` with the same `call_id`, even if the run
is stopped. The file is written atomically, so it is never half-written.

## Tests

```bash
cd tests
python3 -m unittest
```

Most tests need no Docker; the sandbox tests use Docker when it is available.

## Repository layout

```
agentbox          the command (wrapper around src/agentbox)
setup.sh          installs dependencies and builds the sandbox image
src/agentbox/     runner, policy engine, tools, sandbox, trace, redteam, check
sandbox/          Dockerfile and helper.py, which runs inside the container
examples/         an example task and policy
redteam/          three attacks, each with task.json, policy.yaml, attack.json
tests/            unit and integration tests
DESIGN.md         architecture, isolation, policy, weaknesses, next steps
REDTEAM.md        the attacks and what they showed
EXTENSION.md      the Part C feature
```