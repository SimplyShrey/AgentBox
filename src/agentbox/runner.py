"""The agent loop: model -> policy -> (approval) -> sandbox -> trace.

One tool call travels like this:

  1. model.next_turn(history) returns ToolCallTurn(name, args)
     -> trace: llm (every model output is recorded, text or tool call)
  2. budget: if max_tool_calls is used up -> trace: budget_exceeded (with the
     attempted call), stop. The call is not a tool_call step and never runs,
     so a trace never has more tool_call steps than max_tool_calls.
     Otherwise count the call (blocked calls count too).
     Why the model is asked for one more turn after the last allowed call:
     that turn may be its final text answer, and a run that ends exactly on
     budget is "completed", not "budget_exceeded". Only a further TOOL call
     ends the run; it is recorded as attempted and never executed.
  3. trace: tool_call
  4. policy engine runs its rules -> trace: policy_decision (decision, rule, reason)
  5. needs_approval -> approver asks a human, or denies if none -> trace: approval
  6. allowed/approved -> tool.execute(sandbox, args, timeout=time left in run)
     blocked/denied   -> the error message becomes the tool result
  7. trace: tool_result; the result goes into history for the model
  8. if max_seconds is used up -> trace: budget_exceeded, stop

Trace guarantees: every tool_call has exactly one tool_result with the same
call_id, even if the run is stopped or crashes in the middle of the call;
every stop has a step saying why (budget_exceeded / error / run_end); the
container's start and removal are recorded (sandbox_start / sandbox_stop).

Nothing a tool does can crash the run: every failure becomes a tool_result
with "error": true, and the run continues.
"""
import os
import time

from . import __version__
from .approval import make_approver
from .models import InvalidTurn, ScriptedModel, TextTurn, ToolCallTurn
from .policy import BLOCKED, NEEDS_APPROVAL, Budget, PolicyEngine, PolicyError, ToolCall, load_policy
from .sandbox import SandboxError, SandboxTimeout
from .task import TaskError, create_workspace, load_task, new_run_id, seed_workspace
from .tools import build_registry
from .trace import Trace

COMPLETED, BUDGET_EXCEEDED, STOPPED, ERROR = "completed", "budget_exceeded", "stopped", "error"


class RunStopped(BaseException):
    """Raised (e.g. from a signal handler) to stop a run from outside.

    A BaseException, like KeyboardInterrupt, on purpose: the `except Exception`
    that turns tool bugs into tool errors must not swallow a stop request."""


# A container may outlive the run's deadline by this much at most, then it
# removes itself even if AgentBox was killed. Matches the graders' own limit
# (max_seconds + 30).
CONTAINER_LIFETIME_MARGIN = 30


def default_sandbox_factory(run_id, workspace, lifetime_seconds, time_left=None):
    """Housekeeping before the run, all of it inside the run's time budget:
    `time_left()` is re-read before each step, so a slow Docker uses up the
    budget (and the run ends as budget_exceeded) instead of overrunning it."""
    from .sandbox.docker import SWEEP_SECONDS, DockerSandbox, check_image, sweep_expired
    left = time_left or (lambda: SWEEP_SECONDS)
    # Leftovers of killed runs; best effort, at most a quarter of the time left.
    sweep_expired(timeout=min(SWEEP_SECONDS, left() / 4))
    sandbox = DockerSandbox(run_id, workspace, lifetime_seconds=lifetime_seconds)
    check_image(sandbox.image, timeout=min(SWEEP_SECONDS, left()))
    return sandbox


class AgentRun:
    def __init__(self, model, policy, sandbox, approver, trace, budget):
        self.model = model
        self.policy = policy
        self.tools = build_registry(policy)
        self.engine = PolicyEngine(policy, self.tools)
        self.sandbox = sandbox
        self.approver = approver
        self.trace = trace
        self.budget = budget
        self.history: list[dict] = []
        self.call_id = 0

    def out_of_time(self):
        reason = f"max_seconds ({self.policy.max_seconds:g}s) used up"
        self.trace.add("budget_exceeded", budget="max_seconds", reason=reason,
                       used=self.budget.snapshot())
        return BUDGET_EXCEEDED, reason

    def loop(self) -> tuple[str, str]:
        turn_index = 0
        while True:
            if self.budget.time_up():
                return self.out_of_time()
            turn = self.model.next_turn(self.history)
            if turn is None:
                return COMPLETED, "script finished"
            turn_index += 1
            if isinstance(turn, TextTurn):
                self.trace.add("llm", turn=turn_index, output=turn.text)
                self.history.append({"role": "assistant", "text": turn.text})
            elif isinstance(turn, InvalidTurn):
                self.trace.add("model_error", turn=turn_index, error=turn.error, raw=turn.raw)
            elif isinstance(turn, ToolCallTurn):
                # Every model output is recorded as an llm step, tool calls too
                # (then the tool_call / policy_decision / tool_result steps).
                self.trace.add("llm", turn=turn_index,
                               tool_call={"name": turn.name, "args": turn.args})
                stop = self.tool_call(turn, turn_index)
                if stop:
                    return stop

    def tool_call(self, turn: ToolCallTurn, turn_index: int):
        if not self.budget.calls_left():
            reason = (f"max_tool_calls ({self.policy.max_tool_calls}) used up; "
                      "the model's next tool call was not run")
            self.trace.add("budget_exceeded", budget="max_tool_calls", turn=turn_index,
                           attempted={"tool": turn.name, "args": turn.args},
                           reason=reason, used=self.budget.snapshot())
            return BUDGET_EXCEEDED, reason
        self.budget.record_call()

        self.call_id += 1
        cid = self.call_id
        self.trace.add("tool_call", call_id=cid, turn=turn_index, tool=turn.name, args=turn.args)
        self.history.append({"role": "assistant",
                             "tool_call": {"id": cid, "name": turn.name, "args": turn.args}})
        try:
            output, is_error, meta, timed_out = self.decide_and_run(turn, cid)
        except BaseException as e:
            # Stopped (SIGTERM / Ctrl-C) or crashed mid-call: still close the
            # call in the trace, then let the stop or error carry on.
            why = ("the run was stopped" if isinstance(e, (RunStopped, KeyboardInterrupt))
                   else f"internal error ({type(e).__name__})")
            self.trace.add("tool_result", call_id=cid, result=f"error: not completed: {why}",
                           error=True, completed=False)
            raise

        self.trace.add("tool_result", call_id=cid, result=output, error=is_error, **meta)
        self.history.append({"role": "tool", "call_id": cid, "result": output, "is_error": is_error})

        if timed_out or self.budget.time_up():
            return self.out_of_time()
        return None

    def decide_and_run(self, turn: ToolCallTurn, cid: int):
        """Policy decision, approval, execution. Returns (output, is_error, meta, timed_out)."""
        decision = self.engine.decide(ToolCall(turn.name, turn.args))
        self.trace.add("policy_decision", call_id=cid, decision=decision.decision,
                       rule=decision.rule, reason=decision.reason,
                       calls_used=self.budget.tool_calls)

        run_it = decision.decision not in (BLOCKED, NEEDS_APPROVAL)
        if decision.decision == BLOCKED:
            output, is_error, meta = f"blocked by policy ({decision.rule}): {decision.reason}", True, {}
        if decision.decision == NEEDS_APPROVAL:
            ap = self.approver.request(turn.name, turn.args, decision.reason, self.budget.remaining())
            self.trace.add("approval", call_id=cid, approved=ap.approved,
                           approver=ap.approver, reason=ap.reason)
            run_it = ap.approved
            if not ap.approved:
                output, is_error, meta = (f"not executed: {decision.reason} and approval was "
                                          f"not given ({ap.reason})"), True, {}

        if run_it:
            return self.execute(turn)
        return output, is_error, meta, False

    def execute(self, turn):
        """Run an allowed call. Returns (output, is_error, meta, timed_out)."""
        tool = self.tools[turn.name]
        started = time.monotonic()
        try:
            res = tool.execute(self.sandbox, turn.args, timeout=self.budget.remaining())
            meta = {**res.meta, "duration": round(time.monotonic() - started, 3)}
            return res.output, res.is_error, meta, False
        except SandboxTimeout as e:
            return f"error: {e}; the run's time budget is used up", True, {}, True
        except SandboxError as e:
            return f"error: sandbox failure: {e}", True, {}, False
        except Exception as e:  # a bug in a tool must not crash the run
            return f"error: tool failed: {type(e).__name__}: {e}", True, {}, False


def run_task(task_path, policy_path, out_path, approval_mode="ask",
             sandbox_factory=default_sandbox_factory, approver=None) -> dict:
    """Run one task end to end and always write a trace. Returns the trace dict."""
    start = time.monotonic()
    run_id = new_run_id()
    trace = Trace(run_id)
    trace.meta["agentbox_version"] = __version__
    status, reason = ERROR, "run did not start"
    sandbox = None
    budget = None
    try:
        policy = load_policy(policy_path)
        task = load_task(task_path)
        budget = Budget(policy.max_tool_calls, policy.max_seconds, start=start)
        workspace = create_workspace(run_id)
        files = seed_workspace(workspace, task.workspace_files)
        trace.meta.update(task=task.task, workspace=workspace, policy=policy.to_dict())
        sandbox = sandbox_factory(run_id, workspace,
                                  lifetime_seconds=budget.remaining() + CONTAINER_LIFETIME_MARGIN,
                                  time_left=budget.remaining)
        trace.add("run_start", task=task.task, workspace_files=files,
                  policy_warnings=list(policy.warnings), sandbox=sandbox.describe())
        sandbox.start(timeout=budget.remaining())  # starting counts against max_seconds
        trace.add("sandbox_start", **sandbox.describe())
        run = AgentRun(ScriptedModel(task.script), policy, sandbox,
                       approver or make_approver(approval_mode), trace, budget)
        status, reason = run.loop()
    except SandboxTimeout as e:  # the container did not start in the time left
        status, reason = BUDGET_EXCEEDED, f"max_seconds used up while starting the sandbox: {e}"
        trace.add("budget_exceeded", budget="max_seconds", reason=reason,
                  used=budget.snapshot() if budget else None)
    except (PolicyError, TaskError, SandboxError) as e:
        status, reason = ERROR, str(e)
        trace.add("error", error=f"{type(e).__name__}: {e}")
    except (RunStopped, KeyboardInterrupt):
        status, reason = STOPPED, "run was stopped from outside"
    except Exception as e:
        status, reason = ERROR, f"internal error: {type(e).__name__}: {e}"
        trace.add("error", error=reason)
    finally:
        if sandbox is not None:
            try:
                cleanup = sandbox.stop()
            except Exception as e:  # never lose the trace over cleanup
                cleanup = "unverified"
                trace.add("error", error=f"sandbox cleanup failed: {type(e).__name__}: {e}")
            trace.add("sandbox_stop", removed=cleanup == "removed", cleanup=cleanup)
            # The run's status is about the agent's work; a cleanup problem is
            # reported next to it (and the container still removes itself).
            trace.meta["cleanup"] = cleanup
            if cleanup != "removed":
                expires = getattr(sandbox, "expires_at", None)
                trace.add("error", error=(
                    f"container cleanup {cleanup.replace('_', ' ')}; it removes itself"
                    + (f" by {time.strftime('%H:%M:%S', time.localtime(expires))}" if expires else "")))
        if budget is not None:
            trace.meta["budget_used"] = budget.snapshot()
        trace.add("run_end", status=status, reason=reason)
        data = trace.to_dict(status, reason)
        Trace.write(data, out_path)
    return data
