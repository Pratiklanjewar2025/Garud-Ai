"""Pure investigation transition policy shared by future API and workers."""

from typing import Literal

InvestigationState = Literal[
    "queued", "intake", "static", "dynamic", "correlation", "scored", "reported",
    "partial", "failed", "cancelled",
]
StageResult = Literal["pending", "running", "completed", "partial", "failed", "unsupported", "skipped"]

_NORMAL = {
    "queued": {"intake"},
    "intake": {"dynamic", "static"},
    "dynamic": {"static", "correlation"},
    "static": {"dynamic", "correlation"},
    "correlation": {"scored"},
    "scored": {"reported"},
    "reported": set(),
    "partial": set(),
    "failed": set(),
    "cancelled": set(),
}


def may_transition(current: InvestigationState, target: InvestigationState, *, dynamic_result: StageResult | None = None) -> bool:
    """Static→correlation is valid only with an explicit dynamic skip/unsupported result."""
    if current not in _NORMAL or target not in _NORMAL:
        return False
    if target in {"partial", "failed", "cancelled"}:
        return current not in {"reported", "partial", "failed", "cancelled"}
    if target == "correlation" and current == "static":
        return dynamic_result in {"unsupported", "skipped"}
    return target in _NORMAL[current]
