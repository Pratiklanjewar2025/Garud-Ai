"""DroidBot-like model-guided exploration, state graph generation, and evidence correlation."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

from analysis.digital_twin.state import normalize_ui_state


DEFAULT_BUDGET = {
    "max_actions": 50,
    "max_depth": 8,
    "timeout_seconds": 300,
}

DENIED_GUARD_ACTIONS = {
    "FINANCIAL_GUARD",
    "ROOT_GUARD",
    "INSTALL_GUARD",
}


def build_synthetic_state_from_activity(
    package_name: str,
    activity_name: str,
    is_launcher: bool = False,
    is_exported: bool = False,
    layout_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Synthesize a deterministic baseline UI state for an activity when dynamic runner is offline."""
    base_name = activity_name.split(".")[-1]
    elements = []

    # Title / Header
    elements.append({
        "resource_id": f"{package_name}:id/header_title",
        "class_name": "android.widget.TextView",
        "text": base_name,
        "clickable": False,
        "editable": False,
        "bounds": [0, 48, 1080, 168],
    })

    # Common buttons or fields based on naming conventions
    lower_name = base_name.lower()
    if "login" in lower_name or "auth" in lower_name:
        elements.extend([
            {
                "resource_id": f"{package_name}:id/username_input",
                "class_name": "android.widget.EditText",
                "text": "test_user",
                "clickable": True,
                "editable": True,
                "bounds": [72, 300, 1008, 420],
            },
            {
                "resource_id": f"{package_name}:id/password_input",
                "class_name": "android.widget.EditText",
                "text": "[REDACTED]",
                "clickable": True,
                "editable": True,
                "bounds": [72, 450, 1008, 570],
            },
            {
                "resource_id": f"{package_name}:id/btn_login",
                "class_name": "android.widget.Button",
                "text": "Sign In",
                "clickable": True,
                "editable": False,
                "bounds": [72, 620, 1008, 740],
            },
        ])
    elif "main" in lower_name or "home" in lower_name or is_launcher:
        elements.extend([
            {
                "resource_id": f"{package_name}:id/btn_settings",
                "class_name": "android.widget.Button",
                "text": "Settings",
                "clickable": True,
                "editable": False,
                "bounds": [72, 300, 500, 420],
            },
            {
                "resource_id": f"{package_name}:id/content_view",
                "class_name": "android.view.ViewGroup",
                "text": None,
                "clickable": False,
                "editable": False,
                "bounds": [0, 450, 1080, 1920],
            },
        ])
    elif "setting" in lower_name:
        elements.extend([
            {
                "resource_id": f"{package_name}:id/switch_pref",
                "class_name": "android.widget.Switch",
                "text": "Enable Feature",
                "clickable": True,
                "editable": False,
                "bounds": [72, 250, 1008, 350],
            },
            {
                "resource_id": f"{package_name}:id/btn_back",
                "class_name": "android.widget.ImageButton",
                "content_desc": "Navigate Up",
                "clickable": True,
                "editable": False,
                "bounds": [16, 48, 120, 168],
            },
        ])
    else:
        elements.append({
            "resource_id": f"{package_name}:id/main_content",
            "class_name": "android.widget.FrameLayout",
            "text": None,
            "clickable": False,
            "editable": False,
            "bounds": [0, 168, 1080, 1920],
        })

    norm = normalize_ui_state(package_name, activity_name, elements)
    norm["is_launcher"] = is_launcher
    norm["is_exported"] = is_exported
    norm["layout_name"] = layout_name
    return norm


def correlate_events_with_transition(
    start_time: str,
    end_time: str,
    behavior_events: List[Dict[str, Any]],
    network_observations: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Correlate runtime behavior events and network records within an action time window."""
    try:
        t_start = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
        t_end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return {
            "start_time": start_time,
            "end_time": end_time,
            "behavior_event_ids": [],
            "network_observation_ids": [],
        }

    matched_events = []
    for ev in behavior_events:
        ts_str = ev.get("observed_at") or ev.get("timestamp")
        if not ts_str:
            continue
        try:
            ev_time = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            if t_start <= ev_time <= t_end:
                matched_events.append(str(ev.get("id")))
        except (ValueError, TypeError):
            continue

    matched_network = []
    for net in network_observations:
        ts_str = net.get("observed_at") or net.get("timestamp")
        if not ts_str:
            continue
        try:
            net_time = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            if t_start <= net_time <= t_end:
                matched_network.append(str(net.get("id")))
        except (ValueError, TypeError):
            continue

    return {
        "start_time": start_time,
        "end_time": end_time,
        "behavior_event_ids": matched_events,
        "network_observation_ids": matched_network,
    }


def synthesize_ui_graph_from_manifest(
    case_id: str,
    run_id: str,
    sample_id: str,
    package_name: str,
    components: List[Dict[str, Any]],
    behavior_events: Optional[List[Dict[str, Any]]] = None,
    network_observations: Optional[List[Dict[str, Any]]] = None,
    budget: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct a deterministic UI state graph from static components when dynamic runner is unattached."""
    budget = budget or DEFAULT_BUDGET
    now = datetime.now(timezone.utc).isoformat()
    activities = [c for c in components if c.get("kind") == "activity" or "activity" in str(c.get("kind", "")).lower()]

    if not activities:
        # Fallback if component list is empty
        activities = [{"name": f"{package_name}.MainActivity", "exported": True, "intent_filters": [{"actions": ["android.intent.action.MAIN"]}]}]

    states = []
    launcher_state_id = None
    state_id_by_activity = {}

    for index, act in enumerate(activities[: budget["max_depth"]]):
        act_name = act.get("name") or f"Activity_{index}"
        intent_filters = act.get("intent_filters") or []
        is_launcher = any("android.intent.action.MAIN" in filter_item.get("actions", []) for filter_item in intent_filters)
        is_exported = bool(act.get("exported", False))

        state_meta = build_synthetic_state_from_activity(package_name, act_name, is_launcher, is_exported)
        state_id = str(uuid4())
        state_id_by_activity[act_name] = state_id

        if is_launcher and launcher_state_id is None:
            launcher_state_id = state_id

        states.append({
            "id": state_id,
            "case_id": case_id,
            "run_id": run_id,
            "state_hash": state_meta["state_hash"],
            "activity": act_name,
            "role": state_meta["role"],
            "screenshot_evidence_id": None,
            "ui_xml_evidence_id": None,
            "captured_at": now,
            "coverage_status": "partial",
            "structure_summary": state_meta["structure_summary"],
            "elements": state_meta["elements"],
            "is_launcher": is_launcher,
            "is_exported": is_exported,
        })

    # Pick the first state as root if no explicit MAIN launcher was flagged
    if launcher_state_id is None and states:
        launcher_state_id = states[0]["id"]
        states[0]["is_launcher"] = True

    # Connect states with plausible transitions
    transitions = []
    root_id = launcher_state_id or (states[0]["id"] if states else None)

    for i in range(len(states) - 1):
        src = states[i]
        dst = states[i + 1]
        clickable = [e for e in src["elements"] if e["clickable"]]
        target_el = clickable[0] if clickable else None
        action_name = "click" if target_el else "navigate"

        trans_id = str(uuid4())
        action_payload = {
            "action_type": action_name,
            "target_resource_id": target_el["resource_id"] if target_el else None,
            "target_class": target_el["class_name"] if target_el else None,
            "target_text": target_el["text"] if target_el else None,
            "value": "[REDACTED]" if target_el and target_el.get("sensitive") else None,
            "timestamp": now,
        }

        event_range = correlate_events_with_transition(
            now, now, behavior_events or [], network_observations or []
        )

        transitions.append({
            "id": trans_id,
            "case_id": case_id,
            "run_id": run_id,
            "source_state_id": src["id"],
            "target_state_id": dst["id"],
            "action": action_payload,
            "event_range": event_range,
            "created_at": now,
        })

    gaps = [
        "Live dynamic exploration unavailable (external Linux/KVM runner disabled)",
        "UI state graph synthesized from manifest activities and layout structure",
        "Screenshot thumbnails and real UIAutomator node trees require an active runner",
    ]

    return {
        "schema_version": "1.0.0",
        "case_id": case_id,
        "run_id": run_id,
        "sample_id": sample_id,
        "status": "partial",
        "reason": "Static UI state model synthesized; live dynamic runner unattached",
        "root_state_id": root_id,
        "screens_visited": len(states),
        "screens_attempted": len(activities),
        "transitions_count": len(transitions),
        "budget": budget,
        "states": states,
        "transitions": transitions,
        "coverage": {
            "visited_activities": len(states),
            "total_activities": len(activities),
            "coverage_percentage": round((len(states) / max(len(activities), 1)) * 100, 1),
        },
        "gaps": gaps,
    }

