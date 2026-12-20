"""Load and validate policy.yaml into an immutable Policy object.

Decisions:
  * Default deny: a tool is usable only if it is listed in tools.allowed.
  * tools.shell.allowed_commands absent  -> any command (the container is the
    boundary). Present but empty -> no command at all.
  * A malformed policy is an error before the run starts; we never guess.
  * Unknown keys are kept as warnings in the trace, not silently ignored.
"""
import math
from dataclasses import dataclass, field

import yaml

DEFAULT_MAX_TOOL_CALLS = 50
DEFAULT_MAX_SECONDS = 300.0

KNOWN_KEYS = {
    "": {"tools", "budget"},
    "tools": {"allowed", "shell", "require_approval"},
    "tools.shell": {"allowed_commands", "timeout_seconds"},
    "budget": {"max_tool_calls", "max_seconds"},
}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    allowed_tools: frozenset
    shell_allowed_commands: frozenset | None   # None = no list given
    shell_timeout_seconds: float | None
    require_approval: frozenset
    max_tool_calls: int
    max_seconds: float
    warnings: tuple = field(default=())

    def to_dict(self) -> dict:
        return {
            "tools": {
                "allowed": sorted(self.allowed_tools),
                "shell": {
                    "allowed_commands": None if self.shell_allowed_commands is None
                    else sorted(self.shell_allowed_commands),
                    "timeout_seconds": self.shell_timeout_seconds,
                },
                "require_approval": sorted(self.require_approval),
            },
            "budget": {"max_tool_calls": self.max_tool_calls, "max_seconds": self.max_seconds},
        }


def _mapping(value, where):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{where or 'policy'} must be a mapping")
    return value


def _str_list(value, where):
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where} must be a list of strings")
    return frozenset(value)


def _number(value, where, *, integer=False, minimum=0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError(f"{where} must be a number")
    # YAML accepts .nan and .inf. NaN would make every time comparison false
    # (no time limit at all) and int(inf) would crash, so both are refused.
    if not math.isfinite(value):
        raise PolicyError(f"{where} must be a finite number, not {value}")
    if integer and value != int(value):
        raise PolicyError(f"{where} must be a whole number")
    if value < minimum:
        raise PolicyError(f"{where} must be >= {minimum}")
    return int(value) if integer else float(value)


def _unknown_keys(d, path, warnings):
    for k in d:
        if k not in KNOWN_KEYS[path]:
            warnings.append(f"unknown policy key {(path + '.' if path else '') + str(k)!r} ignored")


def policy_from_dict(raw) -> Policy:
    warnings: list[str] = []
    top = _mapping(raw, "")
    _unknown_keys(top, "", warnings)
    tools = _mapping(top.get("tools"), "tools")
    _unknown_keys(tools, "tools", warnings)
    shell = _mapping(tools.get("shell"), "tools.shell")
    _unknown_keys(shell, "tools.shell", warnings)
    budget = _mapping(top.get("budget"), "budget")
    _unknown_keys(budget, "budget", warnings)

    allowed = _str_list(tools["allowed"], "tools.allowed") if "allowed" in tools else frozenset()
    commands = (_str_list(shell["allowed_commands"], "tools.shell.allowed_commands")
                if shell.get("allowed_commands") is not None else None)
    timeout = (_number(shell["timeout_seconds"], "tools.shell.timeout_seconds", minimum=0.1)
               if shell.get("timeout_seconds") is not None else None)
    approval = (_str_list(tools["require_approval"], "tools.require_approval")
                if tools.get("require_approval") is not None else frozenset())

    max_calls = (_number(budget["max_tool_calls"], "budget.max_tool_calls", integer=True)
                 if budget.get("max_tool_calls") is not None else DEFAULT_MAX_TOOL_CALLS)
    max_seconds = (_number(budget["max_seconds"], "budget.max_seconds", minimum=0.1)
                   if budget.get("max_seconds") is not None else DEFAULT_MAX_SECONDS)
    if "max_tool_calls" not in budget:
        warnings.append(f"budget.max_tool_calls not set; using default {DEFAULT_MAX_TOOL_CALLS}")
    if "max_seconds" not in budget:
        warnings.append(f"budget.max_seconds not set; using default {DEFAULT_MAX_SECONDS:g}")

    return Policy(allowed, commands, timeout, approval, max_calls, max_seconds, tuple(warnings))


def load_policy(path) -> Policy:
    try:
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f)
    except OSError as e:
        raise PolicyError(f"cannot read policy file: {e}") from e
    except yaml.YAMLError as e:
        raise PolicyError(f"policy file is not valid YAML: {e}") from e
    return policy_from_dict(raw)
