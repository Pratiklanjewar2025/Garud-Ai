"""Unit tests for Phase 05 Digital Twin UI state normalization, exploration and replay."""
import json
from pathlib import Path
import jsonschema
import pytest

from analysis.digital_twin.state import (
    classify_activity_role,
    detect_guards,
    normalize_element,
    normalize_ui_state,
    redact_sensitive_value,
)
from analysis.digital_twin.explorer import (
    build_synthetic_state_from_activity,
    correlate_events_with_transition,
    synthesize_ui_graph_from_manifest,
)
from analysis.digital_twin.replay import build_replay_sequence

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "contracts" / "schemas"


def test_sensitive_value_redaction():
    text, is_sensitive = redact_sensitive_value("SecretPassword123", "com.app:id/password_input")
    assert is_sensitive is True
    assert text == "[REDACTED]"

    text, is_sensitive = redact_sensitive_value("4111222233334444", "com.app:id/card_number")
    assert is_sensitive is True
    assert text == "[REDACTED]"

    text, is_sensitive = redact_sensitive_value("Regular User Name", "com.app:id/user_name")
    assert is_sensitive is False
    assert text == "Regular User Name"


def test_guard_detection():
    guards = detect_guards("Please enable Accessibility Service for this app", "com.app:id/btn_acc")
    assert "ACCESSIBILITY_GUARD" in guards

    guards = detect_guards("Activate this device admin", "com.app:id/btn_admin")
    assert "DEVICE_ADMIN_GUARD" in guards

    guards = detect_guards("Install unknown apps permission requested", "com.app:id/btn_inst")
    assert "INSTALL_GUARD" in guards

    guards = detect_guards("Confirm money transfer to account", "com.app:id/btn_pay")
    assert "FINANCIAL_GUARD" in guards

    guards = detect_guards("Grant Superuser access", "com.app:id/btn_root")
    assert "ROOT_GUARD" in guards


def test_state_normalization_is_deterministic_and_volatile_resistant():
    elements_v1 = [
        {"resource_id": "app:id/clock", "class_name": "android.widget.TextView", "text": "10:45 AM", "bounds": [0, 0, 100, 50]},
        {"resource_id": "app:id/btn_submit", "class_name": "android.widget.Button", "text": "Submit", "clickable": True, "bounds": [50, 100, 200, 150]},
    ]
    elements_v2 = [
        {"resource_id": "app:id/clock", "class_name": "android.widget.TextView", "text": "11:15 PM", "bounds": [0, 0, 100, 50]},
        {"resource_id": "app:id/btn_submit", "class_name": "android.widget.Button", "text": "Submit", "clickable": True, "bounds": [50, 100, 200, 150]},
    ]

    state_1 = normalize_ui_state("com.test.app", "MainActivity", elements_v1)
    state_2 = normalize_ui_state("com.test.app", "MainActivity", elements_v2)

    # Volatile time string does not change the state hash
    assert state_1["state_hash"] == state_2["state_hash"]


def test_state_normalization_differentiates_different_screens():
    elements_login = [
        {"resource_id": "app:id/username", "class_name": "android.widget.EditText", "text": "user", "bounds": [0, 0, 100, 50]},
    ]
    elements_settings = [
        {"resource_id": "app:id/pref_switch", "class_name": "android.widget.Switch", "text": "Enable", "bounds": [0, 0, 100, 50]},
    ]

    state_login = normalize_ui_state("com.test.app", "LoginActivity", elements_login)
    state_settings = normalize_ui_state("com.test.app", "SettingsActivity", elements_settings)

    assert state_login["state_hash"] != state_settings["state_hash"]
    assert state_login["role"] == "login"
    assert state_settings["role"] == "settings"


def test_activity_role_classification():
    assert classify_activity_role("com.app.SplashActivity", []) == "splash"
    assert classify_activity_role("com.app.LoginActivity", []) == "login"
    assert classify_activity_role("com.app.UserProfileRegistrationActivity", []) == "registration"
    assert classify_activity_role("com.app.MainActivity", []) == "main_dashboard"
    assert classify_activity_role("com.app.AppPreferencesActivity", []) == "settings"
    assert classify_activity_role("com.app.CheckoutPaymentActivity", []) == "payment_form"
    assert classify_activity_role("com.app.TermsWebViewActivity", []) == "webview"


def test_explorer_graph_synthesis_validates_against_schema():
    components = [
        {"kind": "activity", "name": "com.test.app.MainActivity", "exported": True, "intent_filters": [{"actions": ["android.intent.action.MAIN"]}]},
        {"kind": "activity", "name": "com.test.app.SettingsActivity", "exported": False, "intent_filters": []},
        {"kind": "activity", "name": "com.test.app.PaymentActivity", "exported": False, "intent_filters": []},
    ]

    graph = synthesize_ui_graph_from_manifest(
        case_id="3ba7b227-8143-4bec-813e-e4433dc5a1f1",
        run_id="1fb58160-efda-4cbc-bfb3-73e7af7f92c8",
        sample_id="ca9ab8af-6450-4174-9de6-71113cbd1793",
        package_name="com.test.app",
        components=components,
    )

    assert graph["schema_version"] == "1.0.0"
    assert graph["screens_visited"] == 3
    assert len(graph["states"]) == 3
    assert len(graph["transitions"]) == 2
    assert graph["status"] == "partial"
    assert len(graph["gaps"]) > 0

    schema = json.loads((SCHEMAS / "UIGraph.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(graph)


def test_replay_sequence_verification():
    states = [
        {"id": "s1", "activity": "MainActivity", "structure_summary": {"guards": []}},
        {"id": "s2", "activity": "SettingsActivity", "structure_summary": {"guards": []}},
        {"id": "s3", "activity": "AboutActivity", "structure_summary": {"guards": []}},
    ]
    transitions = [
        {"id": "t1", "source_state_id": "s1", "target_state_id": "s2", "action": {"action_type": "click", "target_text": "Settings"}},
        {"id": "t2", "source_state_id": "s2", "target_state_id": "s3", "action": {"action_type": "click", "target_text": "About"}},
    ]

    replay = build_replay_sequence("c1", "r1", "sample1", states, transitions)
    assert replay["reproducible"] is True
    assert replay["steps_count"] == 2
    assert len(replay["deviations"]) == 0


def test_replay_sequence_detects_path_discontinuity_and_guards():
    states = [
        {"id": "s1", "activity": "MainActivity", "structure_summary": {"guards": []}},
        {"id": "s2", "activity": "PaymentActivity", "structure_summary": {"guards": ["FINANCIAL_GUARD"]}},
        {"id": "s3", "activity": "AboutActivity", "structure_summary": {"guards": []}},
    ]
    # Broken transition (skips s2 destination)
    transitions = [
        {"id": "t1", "source_state_id": "s1", "target_state_id": "s2", "action": {"action_type": "click"}},
        {"id": "t2", "source_state_id": "s1", "target_state_id": "s3", "action": {"action_type": "click"}},
    ]

    replay = build_replay_sequence("c1", "r1", "sample1", states, transitions)
    assert replay["reproducible"] is False
    assert len(replay["deviations"]) >= 1


def test_event_correlation():
    b_events = [
        {"id": "b1", "observed_at": "2026-10-21T14:00:02Z", "event_type": "launch"},
        {"id": "b2", "observed_at": "2026-10-21T14:00:10Z", "event_type": "process"},
    ]
    n_events = [
        {"id": "n1", "observed_at": "2026-10-21T14:00:03Z", "protocol": "DNS"},
        {"id": "n2", "observed_at": "2026-10-21T14:00:20Z", "protocol": "TLS"},
    ]

    correlated = correlate_events_with_transition("2026-10-21T14:00:00Z", "2026-10-21T14:00:05Z", b_events, n_events)
    assert "b1" in correlated["behavior_event_ids"]
    assert "b2" not in correlated["behavior_event_ids"]
    assert "n1" in correlated["network_observation_ids"]
    assert "n2" not in correlated["network_observation_ids"]

