# Part C: `agentbox check`, a policy scanner

```
./agentbox check --task task.json --policy policy.yaml [--json] [--strict]
```

## What it does

A static security check of a task and its policy, **before** anything runs —
like a configuration scanner. No command is executed, no container is created,
no workspace is made.

1. **Dry run.** Every scripted tool call goes through the *real* `PolicyEngine`
   and the runner's tool-call budget rule, so `check` cannot disagree with
   `run` (a test checks the predicted decisions equal a real run's). It also
   shows where the budget would stop the script.
2. **Lint.** Ten rules look for dangerous or over-generous settings.
3. **Remediation.** Each finding says how to give the agent less.

| Rule | Severity | Finds |
|---|---|---|
| AB001 | high | an interpreter (`python3`, `bash`, `perl`…) is allowed |
| AB002 | low | shell runs without human approval |
| AB003 | low | an allowed tool the script never uses |
| AB004 | medium | a command that can start other programs (`find -exec`, `xargs`, `env`, `tar`…) |
| AB005 | medium/low | a generous budget, or no budget set (defaults used) |
| AB006 | medium | the script makes more calls than `max_tool_calls` allows |
| AB007 | low | an allowed command the script never runs |
| AB008 | medium | calls that need approval, which are denied with no terminal |
| AB009 | high | shell allowed with no `allowed_commands` (= any command) |
| AB010 | low | settings with no effect (approval for a tool that isn't allowed, unknown keys…) |

`--json` prints the report for CI; `--strict` exits 1 on any high finding.

## Why this feature

Building and attacking AgentBox taught one lesson above all: **the command
allowlist is a convenience, not a boundary.** Red-team attack 02 got `find`
past an allowlist that had no `touch`, and attack 03 used `python3` to hold a
pipe open; only the container stopped them. A policy author cannot see this
from the YAML — `allowed_commands: [ls, find]` *looks* tight. `check` makes it
visible before a run, and run on our own attacks it flags 02 (AB004) and 03
(AB001) without executing anything.

It also fits the design: it reuses the engine instead of re-implementing it,
needs no Docker or network, and each rule is one small class, like the policy
rules.

## Limits

- **Advisory only.** Allowing `python3` is fine when the container contains it;
  the finding makes the trade-off visible, it does not forbid it.
- **It sees the script, not a real model.** "Unused" (AB003/AB007) means
  unused *by this script*; a real LLM's calls are not known in advance.
- **It cannot see what arguments do at runtime.** Attack 01 (a symlink made with
  `ln`, then read) passes the check: whether a path is a symlink is only known
  when it runs, which is why the helper refuses symlinks inside the container.
- The interpreter and exec-capable lists are hand-made and not complete.
