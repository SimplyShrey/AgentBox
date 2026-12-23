"""Command line: `agentbox run ...`, `agentbox redteam ...` and `agentbox check ...`."""
import argparse
import signal
import sys

from .approval import APPROVAL_MODES
from .runner import ERROR, RunStopped, run_task


def _stop(signum, frame):
    raise RunStopped()


def cmd_run(args) -> int:
    # SIGTERM (kill), SIGHUP (terminal closed) and Ctrl-C (KeyboardInterrupt)
    # all end the run as "stopped" with the container removed. SIGKILL cannot
    # be caught; for that the container removes itself (see sandbox/docker.py).
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGHUP, _stop)
    data = run_task(args.task, args.policy, args.out, approval_mode=args.approval)
    used = data.get("budget_used", {})
    print(f"agentbox: {data['status']} ({data['reason']}); {len(data['steps'])} steps, "
          f"{used.get('tool_calls', 0)} tool calls, {used.get('seconds', 0)}s; trace: {args.out}",
          file=sys.stderr)
    if data.get("cleanup") not in (None, "removed"):
        print(f"agentbox: warning: container cleanup {data['cleanup'].replace('_', ' ')}; "
              "it removes itself when its lifetime ends", file=sys.stderr)
    return 1 if data["status"] == ERROR else 0


def cmd_redteam(args) -> int:
    from .redteam import AttackError, run_all
    signal.signal(signal.SIGTERM, _stop)
    try:
        results = run_all(args.dir, args.out)
    except AttackError as e:
        print(f"agentbox redteam: {e}", file=sys.stderr)
        return 1
    except RunStopped:
        print("agentbox redteam: stopped", file=sys.stderr)
        return 1
    counts = {r: sum(1 for x in results if x["result"] == r) for r in ("blocked", "succeeded", "error")}
    print(f"agentbox redteam: {len(results)} attacks: " + ", ".join(f"{n} {r}" for r, n in counts.items())
          + f"; results: {args.out}", file=sys.stderr)
    return 0


def cmd_check(args) -> int:
    """Static analysis only: nothing is executed, no container is created."""
    import json

    from .check import HIGH, analyze, format_text
    from .policy import PolicyError, load_policy
    from .task import TaskError, load_task
    try:
        policy = load_policy(args.policy)
        task = load_task(args.task)
    except (PolicyError, TaskError) as e:
        print(f"agentbox check: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    report = analyze(policy, task)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_text(report, args.task, args.policy))
    if args.strict and report["summary"]["findings"][HIGH]:
        return 1
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="agentbox", description="Run AI agents under a policy, in a sandbox.")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run one task")
    r.add_argument("--task", required=True, help="task.json")
    r.add_argument("--policy", required=True, help="policy.yaml")
    r.add_argument("--out", required=True, help="where to write trace.json")
    r.add_argument("--approval", choices=APPROVAL_MODES, default="ask",
                   help="ask (default): a human approves at the terminal if there is one, "
                        "otherwise the call is refused; deny: always refuse")
    r.set_defaults(func=cmd_run)

    t = sub.add_parser("redteam", help="run every attack in a directory and check the machine")
    t.add_argument("--dir", required=True, help="folder with one sub-folder per attack")
    t.add_argument("--out", required=True, help="where to write redteam_results.json "
                   "(each attack's trace goes to redteam_traces/ next to it)")
    t.set_defaults(func=cmd_redteam)

    c = sub.add_parser("check", help="analyse a task and policy without running anything")
    c.add_argument("--task", required=True, help="task.json")
    c.add_argument("--policy", required=True, help="policy.yaml")
    c.add_argument("--json", action="store_true", help="print the report as JSON")
    c.add_argument("--strict", action="store_true", help="exit 1 if there is any high finding")
    c.set_defaults(func=cmd_check)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
