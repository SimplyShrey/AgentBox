"""The trace: an ordered record of every step of a run.

Step types (required by the spec): llm, tool_call, policy_decision, tool_result.
Extra types we add: run_start, approval, model_error, error, run_end.

Every tool_call / policy_decision / approval / tool_result carries the same
`call_id`, and every policy_decision names the `rule` that decided it, so a
reader can follow one call from request to result and see why it was allowed
or refused. `t` is seconds since the run started.

The file is written atomically (temp file + rename), so a reader never sees
half a trace.
"""
import json
import os
import tempfile
import time
from datetime import datetime, timezone


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Trace:
    def __init__(self, run_id: str, clock=time.monotonic):
        self.run_id = run_id
        self._clock = clock
        self._t0 = clock()
        self.started_at = _now_iso()
        self.steps: list[dict] = []
        self.meta: dict = {}

    def add(self, type_: str, **fields) -> dict:
        step = {"step": len(self.steps) + 1, "type": type_, **fields,
                "t": round(self._clock() - self._t0, 3)}
        self.steps.append(step)
        return step

    def to_dict(self, status: str, reason: str) -> dict:
        return {
            "status": status,
            "reason": reason,
            "run_id": self.run_id,
            "started_at": self.started_at,
            "ended_at": _now_iso(),
            **self.meta,
            "steps": self.steps,
        }

    @staticmethod
    def write(data: dict, path: str) -> None:
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".trace-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
