"""Deterministic UI state normalization, sensitive field redaction, and guard detection."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

SENSITIVE_PATTERNS = re.compile(
    r"(password|passwd|pin|cvv|card_number|credit_card|cvc|ssn|secret|token|auth_key|otp|balance|bank_account|routing)",
    re.IGNORECASE,
)

VOLATILE_TEXT_PATTERNS = re.compile(
    r"(\b\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM|am|pm)?\b|\b\d{1,2}/\d{1,2}/\d{2,4}\b|\b\d+%\b)",
)

GUARD_RULES = {
    "ACCESSIBILITY_GUARD": re.compile(r"(accessibility\s*service|enable\s*accessibility|bind_accessibility)", re.IGNORECASE),
    "DEVICE_ADMIN_GUARD": re.compile(r"(device\s*admin|activate\s*this\s*device\s*admin|device_policy_manager)", re.IGNORECASE),
    "OVERLAY_GUARD": re.compile(r"(display\s*over\s*other\s*apps|system_alert_window|draw\s*overlays)", re.IGNORECASE),
    "INSTALL_GUARD": re.compile(r"(install\s*unknown\s*apps|request_install_packages|package_installer)", re.IGNORECASE),
    "PERMISSION_GUARD": re.compile(r"(grant\s*permission|allow\s+.*\s+to\s+access|permission_controller)", re.IGNORECASE),
    "FINANCIAL_GUARD": re.compile(r"(confirm\s*(?:.*)?(?:payment|transfer|transaction)|pay\s*now|send\s*money|money\s*transfer)", re.IGNORECASE),
    "ROOT_GUARD": re.compile(r"(superuser|su\s*request|grant\s*root)", re.IGNORECASE),
}


def redact_sensitive_value(text: Optional[str], resource_id: str = "", class_name: str = "") -> Tuple[Optional[str], bool]:
    """Redact sensitive text content, returning (sanitized_text, was_sensitive)."""
    if text is None:
        return None, False
    is_sensitive = False
    if SENSITIVE_PATTERNS.search(resource_id) or SENSITIVE_PATTERNS.search(class_name) or SENSITIVE_PATTERNS.search(text):
        is_sensitive = True
    if "password" in class_name.lower() or "edittext" in class_name.lower() and SENSITIVE_PATTERNS.search(resource_id):
        is_sensitive = True

    if is_sensitive:
        return "[REDACTED]", True
    return text, False


def detect_guards(text: str, resource_id: str = "", activity: str = "") -> List[str]:
    """Detect privileged action triggers and security screen guards."""
    combined = f"{text} {resource_id} {activity}"
    detected = []
    for guard_name, pattern in GUARD_RULES.items():
        if pattern.search(combined):
            detected.append(guard_name)
    return detected


def classify_activity_role(activity: str, elements: List[Dict[str, Any]]) -> str:
    """Classify the semantic purpose of a UI screen."""
    act_lower = activity.lower()
    if any(k in act_lower for k in ("splash", "welcome", "intro")):
        return "splash"
    if any(k in act_lower for k in ("login", "signin", "auth", "credential")):
        return "login"
    if any(k in act_lower for k in ("regist", "signup", "enroll")):
        return "registration"
    if any(k in act_lower for k in ("main", "home", "dashboard", "feed")):
        return "main_dashboard"
    if any(k in act_lower for k in ("setting", "preference", "config")):
        return "settings"
    if any(k in act_lower for k in ("payment", "checkout", "transfer", "wallet")):
        return "payment_form"
    if any(k in act_lower for k in ("web", "browser")):
        return "webview"
    if any(k in act_lower for k in ("dialog", "alert", "prompt")):
        return "dialog"

    # Analyze element hints if activity name is generic
    all_text = " ".join((e.get("text") or "") for e in elements).lower()
    if "login" in all_text or "sign in" in all_text:
        return "login"
    if "dashboard" in all_text or "overview" in all_text:
        return "main_dashboard"
    if "settings" in all_text:
        return "settings"
    return "general_activity"


def normalize_element(raw_element: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a UI element, redacting sensitive text and volatile variables."""
    resource_id = str(raw_element.get("resource_id") or "")
    class_name = str(raw_element.get("class_name") or "android.view.View")
    original_text = raw_element.get("text")
    clean_text, is_sensitive = redact_sensitive_value(original_text, resource_id, class_name)

    # Filter out volatile clock / battery text for hashing
    hashable_text = clean_text or ""
    if VOLATILE_TEXT_PATTERNS.search(hashable_text):
        hashable_text = VOLATILE_TEXT_PATTERNS.sub("[VOLATILE]", hashable_text)

    guards = detect_guards(clean_text or "", resource_id)

    bounds = raw_element.get("bounds") or [0, 0, 0, 0]
    if isinstance(bounds, (list, tuple)) and len(bounds) == 4:
        norm_bounds = [int(b) for b in bounds]
    else:
        norm_bounds = [0, 0, 0, 0]

    return {
        "resource_id": resource_id[:120],
        "class_name": class_name[:120],
        "text": clean_text[:200] if clean_text else None,
        "hashable_text": hashable_text[:200],
        "content_desc": (str(raw_element.get("content_desc"))[:200]) if raw_element.get("content_desc") else None,
        "bounds": norm_bounds,
        "clickable": bool(raw_element.get("clickable", False)),
        "editable": bool(raw_element.get("editable", False)),
        "focusable": bool(raw_element.get("focusable", False)),
        "scrollable": bool(raw_element.get("scrollable", False)),
        "sensitive": is_sensitive,
        "guards": guards,
    }


def normalize_ui_state(
    package_name: str,
    activity_name: str,
    elements: List[Dict[str, Any]],
    view_hierarchy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Generate a deterministic state hash and structure summary for a UI screen."""
    normalized_elements = [normalize_element(e) for e in elements]

    # Sort elements deterministically for stable hashing
    sorted_elements = sorted(
        normalized_elements,
        key=lambda e: (e["class_name"], e["resource_id"], e["bounds"][0], e["bounds"][1]),
    )

    # Hash payload incorporates package, activity, and sorted element structural signatures
    hash_payload = {
        "package": package_name.strip(),
        "activity": activity_name.strip(),
        "elements": [
            {
                "c": e["class_name"],
                "id": e["resource_id"],
                "t": e["hashable_text"],
                "cl": e["clickable"],
                "ed": e["editable"],
                "b": e["bounds"],
            }
            for e in sorted_elements
        ],
    }

    raw_json = json.dumps(hash_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    state_hash = hashlib.sha256(raw_json).hexdigest()

    # Aggregate guards and metadata
    all_guards = sorted({g for e in normalized_elements for g in e["guards"]})
    all_guards.extend(detect_guards("", "", activity_name))
    all_guards = sorted(set(all_guards))

    role = classify_activity_role(activity_name, normalized_elements)

    structure_summary = {
        "role": role,
        "total_elements": len(normalized_elements),
        "clickable_elements": sum(1 for e in normalized_elements if e["clickable"]),
        "editable_inputs": sum(1 for e in normalized_elements if e["editable"]),
        "sensitive_fields": sum(1 for e in normalized_elements if e["sensitive"]),
        "guards": all_guards,
        "has_sensitive_inputs": any(e["sensitive"] for e in normalized_elements),
    }

    return {
        "state_hash": state_hash,
        "activity": activity_name,
        "package_name": package_name,
        "role": role,
        "elements": normalized_elements,
        "structure_summary": structure_summary,
        "guards": all_guards,
    }
