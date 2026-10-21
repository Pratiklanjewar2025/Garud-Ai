"""Sanitized UI interaction replay verification and deviation tracking."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


def build_replay_sequence(
    case_id: str,
    run_id: str,
    sample_id: str,
    states: List[Dict[str, Any]],
    transitions: List[Dict[str, Any]],
    environment: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compile and validate a deterministic action replay sequence from state transitions."""
    state_map = {s["id"]: s for s in states}
    deviations: List[str] = []
    steps: List[Dict[str, Any]] = []

    if not states:
        return {
            "schema_version": "1.0.0",
            "case_id": case_id,
            "run_id": run_id,
            "sample_id": sample_id,
            "status": "unsupported",
            "reproducible": False,
            "initial_state_id": None,
            "final_state_id": None,
            "steps": [],
            "environment": environment or {},
            "deviations": ["No recorded UI states available for replay"],
            "gaps": ["No UI states recorded"],
        }

    initial_state_id = states[0]["id"]
    final_state_id = states[-1]["id"] if states else initial_state_id
    current_state_id = initial_state_id

    for index, trans in enumerate(transitions):
        src_id = trans.get("source_state_id")
        dst_id = trans.get("target_state_id")
        action = trans.get("action") or {}

        if src_id not in state_map:
            deviations.append(f"Step {index + 1}: source state {src_id} not found in state graph")
            continue
        if dst_id not in state_map:
            deviations.append(f"Step {index + 1}: target state {dst_id} not found in state graph")
            continue

        # Check path continuity
        if src_id != current_state_id and index > 0:
            deviations.append(f"Step {index + 1}: path discontinuity between {current_state_id} and {src_id}")

        # Check guard compliance
        src_state = state_map[src_id]
        guards = src_state.get("structure_summary", {}).get("guards", [])
        if any(g in ("FINANCIAL_GUARD", "ROOT_GUARD") for g in guards):
            deviations.append(f"Step {index + 1}: prohibited guard action bypassed in {src_state.get('activity')}")

        steps.append({
            "step_no": index + 1,
            "transition_id": trans.get("id"),
            "source_state_id": src_id,
            "target_state_id": dst_id,
            "source_activity": src_state.get("activity"),
            "target_activity": state_map[dst_id].get("activity"),
            "action": {
                "type": action.get("action_type") or "click",
                "target_resource_id": action.get("target_resource_id"),
                "target_text": action.get("target_text"),
                "value_redacted": action.get("value") == "[REDACTED]",
            },
            "status": "verified" if not deviations else "diverged",
        })
        current_state_id = dst_id

    is_reproducible = len(deviations) == 0 and len(steps) > 0

    return {
        "schema_version": "1.0.0",
        "case_id": case_id,
        "run_id": run_id,
        "sample_id": sample_id,
        "status": "completed" if is_reproducible else "partial",
        "reproducible": is_reproducible,
        "initial_state_id": initial_state_id,
        "final_state_id": final_state_id,
        "steps_count": len(steps),
        "steps": steps,
        "environment": environment or {"engine": "garud-twin/1.0.0", "mode": "model_guided_simulation"},
        "deviations": deviations,
        "gaps": ["Live physical replay requires external KVM Android emulator"] if not environment else [],
    }

