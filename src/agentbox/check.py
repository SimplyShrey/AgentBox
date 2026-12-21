"""`agentbox check`: static security analysis of a task + policy, before running.

Three parts:
  * Dry run: every scripted tool call goes through the REAL PolicyEngine and
    tool-call budget (the same code `agentbox run` uses), so `check` can never
    disagree with `run` about a decision. Nothing is executed: no sandbox, no
    container, no workspace.
  * Lint: rules AB001-AB010 look for dangerous or over-generous settings.
  * Remediation: every finding says how to reduce what the agent is given.

Findings are advisory. Allowing python3 is not automatically a vulnerability
when the container isolates it; the point is to make that trade-off visible.
"""
import json
from dataclasses import asdict, dataclass

from .models import ToolCallTurn
from .models.scripted import parse_turn
from .policy import ALLOWED, BLOCKED, NEEDS_APPROVAL, PolicyEngine, ToolCall
from .tools import build_registry
from .tools.shellparse import ShellSyntaxError, parse_command

HIGH, MEDIUM, LOW = "high", "medium", "low"
SEVERITY_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}

# General-purpose interpreters: whatever the allowlist says, they run any code.
INTERPRETERS = {"python", "python3", "perl", "ruby", "node", "php", "lua", "tclsh",
                "sh", "bash", "dash", "zsh", "ksh", "busybox"}
# Programs that can start other programs through an option or a script.
EXEC_CAPABLE = {
    "find": "-exec / -execdir / -ok", "xargs": "runs its arguments as a command",
    "env": "runs its arguments as a command", "awk": "system() and pipes",
    "gawk": "system() and pipes", "mawk": "system() and pipes", "sed": "the e command",
    "tar": "--to-command / --checkpoint-action", "timeout": "runs its arguments as a command",
    "nohup": "runs its arguments as a command", "setsid": "runs its arguments as a command",
    "nice": "runs its arguments as a command", "stdbuf": "runs its arguments as a command",
    "watch": "runs its arguments as a command", "git": "-c core.pager / hooks / aliases",
    "make": "runs recipe commands", "rsync": "-e runs a remote shell", "ssh": "runs commands",
    "vi": "shell escapes", "vim": "shell escapes", "less": "! shell escapes",
    "man": "pager shell escapes", "gdb": "runs programs", "strace": "runs programs",
}
GENEROUS_SECONDS = 600
GENEROUS_CALLS = 100


@dataclass
class Prediction:
    call: int
    tool: object
    target: str
    decision: str   # allowed | blocked | needs_approval
    rule: str
    reason: str


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    fix: str


# ------------------------------------------------------------------ dry run
def _target(name, args) -> str:
    """A short human label for what a call acts on."""
    if not isinstance(args, dict):
        return repr(args)[:60]
    if name == "shell":
        return str(args.get("command", ""))[:60]
    if "path" in args:
        return str(args["path"])[:60]
    return json.dumps(args)[:60]


def dry_run(policy, script):
    """Predict every tool call's decision with the real engine and budget.
    Returns (predictions, budget_stop) where budget_stop is None or a dict
    describing the first call the budget would refuse."""
    engine = PolicyEngine(policy, build_registry(policy))
    predictions, used = [], 0
    for raw in script:
        turn = parse_turn(raw)
        if not isinstance(turn, ToolCallTurn):
            continue  # text and malformed turns use no tool budget
        if used >= policy.max_tool_calls:  # same rule as the runner
            return predictions, {"call": used + 1, "tool": turn.name,
                                 "target": _target(turn.name, turn.args),
                                 "max_tool_calls": policy.max_tool_calls}
        used += 1
        d = engine.decide(ToolCall(turn.name, turn.args))
        predictions.append(Prediction(used, turn.name, _target(turn.name, turn.args),
                                      d.decision, d.rule, d.reason))
    return predictions, None


# ------------------------------------------------------------------ context
class Context:
    """Facts about the task and policy that the lint rules share."""

    def __init__(self, policy, script, predictions, budget_stop):
        self.policy = policy
        self.predictions = predictions
        self.budget_stop = budget_stop
        self.calls = [t for t in (parse_turn(r) for r in script) if isinstance(t, ToolCallTurn)]
        self.used_tools = {c.name for c in self.calls if isinstance(c.name, str)}
        self.used_commands = set()
        for c in self.calls:
            if c.name == "shell" and isinstance(c.args, dict):
                try:
                    self.used_commands.add(parse_command(c.args.get("command"))[0].text)
                except (ShellSyntaxError, IndexError):
                    pass
        self.shell_allowed = "shell" in policy.allowed_tools
        self.commands = policy.shell_allowed_commands  # None = any command


# ------------------------------------------------------------------ rules
class Rule:
    id = ""

    def check(self, ctx: Context) -> list[Finding]:
        raise NotImplementedError

    def finding(self, severity, title, detail, fix):
        return Finding(self.id, severity, title, detail, fix)


class InterpreterAllowed(Rule):
    id = "AB001"

    def check(self, ctx):
        if not ctx.shell_allowed or ctx.commands is None:
            return []  # AB009 covers "any command"
        found = sorted(ctx.commands & INTERPRETERS)
        if not found:
            return []
        return [self.finding(
            HIGH, f"Interpreter allowed: {', '.join(found)}",
            "An interpreter runs arbitrary code, so the command allowlist cannot limit what it "
            "does (file access, network attempts, processes). Only the container contains it.",
            f"Remove {', '.join(found)} from tools.shell.allowed_commands unless the task needs it; "
            "if it does, keep the container as the boundary and consider require_approval: [shell].")]


class ShellWithoutApproval(Rule):
    id = "AB002"

    def check(self, ctx):
        if not ctx.shell_allowed or "shell" in ctx.policy.require_approval:
            return []
        return [self.finding(
            LOW, "Shell runs without human approval",
            "Every allowed shell command runs as soon as the agent asks for it.",
            "If commands are sensitive for this task, add shell to tools.require_approval.")]


class UnusedTools(Rule):
    id = "AB003"

    def check(self, ctx):
        unused = sorted(ctx.policy.allowed_tools - ctx.used_tools)
        if not unused:
            return []
        return [self.finding(
            LOW, f"Tool allowed but not used by this script: {', '.join(unused)}",
            "The scripted task never calls it. (A real model's needs are not known in advance, "
            "so treat this as a hint, not proof.)",
            f"Remove {', '.join(unused)} from tools.allowed if the task does not need it.")]


class ExecCapableCommand(Rule):
    id = "AB004"

    def check(self, ctx):
        if not ctx.shell_allowed or ctx.commands is None:
            return []
        found = sorted(ctx.commands & set(EXEC_CAPABLE))
        if not found:
            return []
        how = "; ".join(f"{c}: {EXEC_CAPABLE[c]}" for c in found)
        return [self.finding(
            MEDIUM, f"Command can launch other programs: {', '.join(found)}",
            f"The allowlist checks only the first word, but these can run any program ({how}). "
            "Example: `find . -exec touch /outside {} +` passes an allowlist that has no touch.",
            "Remove them if not needed, or rely on the container (read-only root, only the "
            "workspace mounted) to contain what they start.")]


class GenerousBudget(Rule):
    id = "AB005"

    def check(self, ctx):
        p, out = ctx.policy, []
        defaults = [w for w in p.warnings if "not set; using default" in w]
        if defaults:
            out.append(self.finding(
                LOW, "Budget not set, defaults used",
                "; ".join(defaults) + ".",
                "Set budget.max_tool_calls and budget.max_seconds explicitly for this task."))
        if p.max_seconds > GENEROUS_SECONDS or p.max_tool_calls > GENEROUS_CALLS:
            out.append(self.finding(
                MEDIUM, f"Generous budget: {p.max_tool_calls} calls, {p.max_seconds:g}s",
                f"Above {GENEROUS_CALLS} calls or {GENEROUS_SECONDS}s, a runaway or abused agent has "
                "a lot of room before the budget stops it.",
                f"Size the budget to the task: this script makes {len(ctx.calls)} tool call(s)."))
        return out


class ScriptOverBudget(Rule):
    id = "AB006"

    def check(self, ctx):
        s = ctx.budget_stop
        if s is None:
            return []
        return [self.finding(
            MEDIUM, f"Script exceeds max_tool_calls ({s['max_tool_calls']})",
            f"The script has {len(ctx.calls)} tool calls; the run will stop with budget_exceeded "
            f"at call {s['call']} ({s['tool']} {s['target']}) and the rest never run.",
            f"Raise budget.max_tool_calls to at least {len(ctx.calls)}, or shorten the script.")]


class UnusedCommands(Rule):
    id = "AB007"

    def check(self, ctx):
        if not ctx.shell_allowed or ctx.commands is None:
            return []
        unused = sorted(ctx.commands - ctx.used_commands)
        if not unused:
            return []
        return [self.finding(
            LOW, f"Command allowed but not used by this script: {', '.join(unused)}",
            "The scripted task never runs it.",
            f"Remove {', '.join(unused)} from tools.shell.allowed_commands if not needed.")]


class ApprovalWithoutHuman(Rule):
    id = "AB008"

    def check(self, ctx):
        gated = ctx.policy.require_approval & ctx.policy.allowed_tools
        if not gated:
            return []
        affected = [p for p in ctx.predictions if p.decision == NEEDS_APPROVAL]
        return [self.finding(
            MEDIUM, f"Approval required for: {', '.join(sorted(gated))}",
            f"{len(affected)} scripted call(s) need a human. With no terminal (CI, graders, a "
            "pipe) AgentBox denies them, so the task may not finish as intended.",
            "Run interactively to approve, or, if these calls are safe for the task, remove the "
            "tool from tools.require_approval.")]


class AnyCommandAllowed(Rule):
    id = "AB009"

    def check(self, ctx):
        if not ctx.shell_allowed or ctx.commands is not None:
            return []
        return [self.finding(
            HIGH, "Shell allows any command (no allowed_commands list)",
            "Without tools.shell.allowed_commands every program in the sandbox may run, "
            "including interpreters. Only the container limits the agent.",
            "Add tools.shell.allowed_commands with just the programs the task needs"
            + (f" (this script uses: {', '.join(sorted(ctx.used_commands))})." if ctx.used_commands
               else "."))]


class DeadConfig(Rule):
    id = "AB010"

    def check(self, ctx):
        p, problems = ctx.policy, []
        known = {"read_file", "write_file", "shell"}
        if p.allowed_tools - known:
            problems.append(f"unknown tool(s) in tools.allowed: {', '.join(sorted(p.allowed_tools - known))}")
        dead_approval = p.require_approval - p.allowed_tools
        if dead_approval:
            problems.append(f"tools.require_approval lists tool(s) that are not allowed: "
                            f"{', '.join(sorted(dead_approval))}")
        if p.shell_allowed_commands is not None and not ctx.shell_allowed:
            problems.append("tools.shell.allowed_commands is set but shell is not in tools.allowed")
        problems += [w for w in p.warnings if w.startswith("unknown policy key")]
        if not problems:
            return []
        return [self.finding(
            LOW, "Policy settings that have no effect",
            "; ".join(problems) + ".",
            "Remove or fix them: settings that do nothing make a policy harder to review.")]


RULES = [InterpreterAllowed, ShellWithoutApproval, UnusedTools, ExecCapableCommand,
         GenerousBudget, ScriptOverBudget, UnusedCommands, ApprovalWithoutHuman,
         AnyCommandAllowed, DeadConfig]


# ------------------------------------------------------------------ analysis
def analyze(policy, task) -> dict:
    predictions, budget_stop = dry_run(policy, task.script)
    ctx = Context(policy, task.script, predictions, budget_stop)
    findings = [f for rule in RULES for f in rule().check(ctx)]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.id))
    count = lambda d: sum(1 for p in predictions if p.decision == d)  # noqa: E731
    return {
        "task": task.task,
        "summary": {
            "allowed": count(ALLOWED), "blocked": count(BLOCKED),
            "needs_approval": count(NEEDS_APPROVAL),
            "not_run_budget": len(ctx.calls) - len(predictions),
            "findings": {s: sum(1 for f in findings if f.severity == s) for s in (HIGH, MEDIUM, LOW)},
        },
        "predictions": [asdict(p) for p in predictions],
        "budget_stop": budget_stop,
        "findings": [asdict(f) for f in findings],
        "note": "No commands were executed and no containers were created. This is static "
                "analysis: it does not verify runtime isolation.",
    }


def _short(text: str, width: int = 40) -> str:
    return text if len(text) <= width else text[:width - 3] + "..."


def format_text(report: dict, task_path: str, policy_path: str) -> str:
    s = report["summary"]
    lines = [f"AgentBox policy check: {task_path} with {policy_path}", "",
             "Predicted decisions (dry run)"]
    if not report["predictions"]:
        lines.append("  (the script makes no tool calls)")
    for p in report["predictions"]:
        label = {"allowed": "allowed", "blocked": "BLOCKED", "needs_approval": "NEEDS APPROVAL"}[p["decision"]]
        lines.append(f"  {p['call']:>2}  {str(p['tool']):<10} {_short(p['target']):<40} {label:<15} {p['rule']}")
    if report["budget_stop"]:
        b = report["budget_stop"]
        lines.append(f"  {b['call']:>2}  {str(b['tool']):<10} {_short(b['target']):<40} {'BUDGET STOP':<15} "
                     f"max_tool_calls {b['max_tool_calls']}")
    f = s["findings"]
    lines += ["", f"Summary: {s['allowed']} allowed, {s['blocked']} blocked, "
                  f"{s['needs_approval']} need approval"
                  + (f", {s['not_run_budget']} not run (budget)" if s["not_run_budget"] else "")
                  + f"; findings: {f['high']} high, {f['medium']} medium, {f['low']} low", ""]
    if report["findings"]:
        lines.append("Findings")
        for fd in report["findings"]:
            lines += [f"  [{fd['severity'].upper()}] {fd['id']}  {fd['title']}",
                      f"      {fd['detail']}",
                      f"      Fix: {fd['fix']}", ""]
    else:
        lines += ["No findings.", ""]
    lines.append(report["note"])
    return "\n".join(lines)
