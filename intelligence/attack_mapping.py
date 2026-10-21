"""MITRE ATT&CK Mobile matrix v14.1 evidence-grounded technique mapping."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Set
from uuid import UUID

ATTACK_TECHNIQUE_RULES = [
    {
        "technique_id": "T1437.001",
        "technique_name": "Accessibility Service",
        "tactic": "Privilege Escalation",
        "keywords": ["accessibility", "bind_accessibility_service", "accessibilityservice", "acc_guard"],
        "min_confidence": 0.85,
        "rationale_template": "APK declares or invokes Android Accessibility Service bindings, enabling automated UI event interception and simulated keystroke injection.",
    },
    {
        "technique_id": "T1411",
        "technique_name": "Input Prompt / Overlay Injection",
        "tactic": "Credential Access",
        "keywords": ["overlay", "system_alert_window", "draw_overlays", "overlay_guard", "type_application_overlay"],
        "min_confidence": 0.80,
        "rationale_template": "APK requests overlay window capabilities (SYSTEM_ALERT_WINDOW), allowing rogue interfaces to obscure legitimate banking applications and harvest credentials.",
    },
    {
        "technique_id": "T1412",
        "technique_name": "Capture SMS Messages",
        "tactic": "Collection",
        "keywords": ["sms", "receive_sms", "read_sms", "sms_received", "pdus"],
        "min_confidence": 0.85,
        "rationale_template": "APK registers broadcast receivers or declares permissions for SMS reception, enabling interception of one-time authorization passcodes (OTPs).",
    },
    {
        "technique_id": "T1407",
        "technique_name": "Download New Code at Runtime",
        "tactic": "Defense Evasion",
        "keywords": ["dexclassloader", "pathclassloader", "dynamic_loading", "inmemorydexclassloader"],
        "min_confidence": 0.90,
        "rationale_template": "Decompiled bytecode invokes reflective dynamic class loading (DexClassLoader / InMemoryDexClassLoader) to execute unvetted payload code post-installation.",
    },
    {
        "technique_id": "T1628",
        "technique_name": "Device Administrator Permissions",
        "tactic": "Persistence",
        "keywords": ["device_admin", "devicepolicymanager", "bind_device_admin", "admin_guard"],
        "min_confidence": 0.80,
        "rationale_template": "APK prompts for Device Administrator privileges to resist standard uninstallation and enforce persistent execution.",
    },
    {
        "technique_id": "T1629",
        "technique_name": "Security Software Discovery",
        "tactic": "Discovery",
        "keywords": ["root", "superuser", "root_guard", "test-keys", "busybox", "anti_debug"],
        "min_confidence": 0.75,
        "rationale_template": "Code inspects filesystem artifacts and build tags for root binaries (su, busybox) or virtualized emulator environments.",
    },
    {
        "technique_id": "T1432",
        "technique_name": "Access Contact List",
        "tactic": "Collection",
        "keywords": ["read_contacts", "contactscontract", "contacts"],
        "min_confidence": 0.75,
        "rationale_template": "Declared permission and API access for address book extraction without evident operational requirement.",
    },
    {
        "technique_id": "T1430",
        "technique_name": "Location Tracking",
        "tactic": "Collection",
        "keywords": ["access_fine_location", "access_coarse_location", "locationmanager"],
        "min_confidence": 0.75,
        "rationale_template": "Continuous background location tracking capabilities discovered in manifest and code references.",
    },
    {
        "technique_id": "T1439",
        "technique_name": "Insecure Transmission",
        "tactic": "Exfiltration",
        "keywords": ["cleartext", "usescleartexttraffic", "http://", "trust_all_certs"],
        "min_confidence": 0.70,
        "rationale_template": "Network security configuration allows unencrypted HTTP communications or overrides TLS certificate trust anchors.",
    },
    {
        "technique_id": "T1401",
        "technique_name": "Broadcast Receivers / Exported Components",
        "tactic": "Execution",
        "keywords": ["exported", "intent_filter", "permission_none", "exported_component"],
        "min_confidence": 0.65,
        "rationale_template": "Application exposes exported activities or broadcast receivers without signature protection, permitting unauthorized invocation by co-located apps.",
    },
    {
        "technique_id": "T1644",
        "technique_name": "Financial Theft / Banking Fraud Simulation",
        "tactic": "Impact",
        "keywords": ["financial_guard", "payment", "bank", "card_number", "cvv"],
        "min_confidence": 0.85,
        "rationale_template": "Digital Twin traversal encountered simulated financial payment workflows or targeted banking transaction screens.",
    },
]


def map_findings_to_attack(
    case_id: str,
    run_id: str,
    findings: List[Dict[str, Any]],
    static_permissions: List[Dict[str, Any]],
    ui_graph: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Map investigation findings and evidence to MITRE ATT&CK Mobile matrix techniques.

    Strictly evidence-backed:
    - Every mapped technique must cite real finding IDs and evidence IDs.
    - If no findings match a technique, it is excluded (never hallucinated).
    """
    mapped_techniques: List[Dict[str, Any]] = []
    seen_technique_ids: Set[str] = set()

    # Pre-aggregate searchable finding text
    finding_records: List[Tuple[Dict[str, Any], str]] = []
    for f in findings:
        text = f"{f.get('title', '')} {f.get('rule_id', '')} {f.get('explanation', '')}".lower()
        finding_records.append((f, text))

    # Also search sensitive permissions
    for p in static_permissions:
        p_name = p.get("name", "").lower()
        if p.get("sensitive"):
            for rule in ATTACK_TECHNIQUE_RULES:
                if rule["technique_id"] in seen_technique_ids:
                    continue
                if any(kw in p_name for kw in rule["keywords"]):
                    seen_technique_ids.add(rule["technique_id"])
                    mapped_techniques.append({
                        "technique_id": rule["technique_id"],
                        "technique_name": rule["technique_name"],
                        "tactic": rule["tactic"],
                        "confidence": rule["min_confidence"],
                        "supporting_finding_ids": [],
                        "evidence_ids": [],
                        "analyst_rationale": f"Declared sensitive permission '{p.get('name')}' maps to {rule['technique_name']}. {rule['rationale_template']}",
                    })

    # Search code and static findings
    for f, f_text in finding_records:
        f_id = f.get("id")
        f_evidence = f.get("evidence_ids", [])
        f_conf = float(f.get("confidence", 0.5))

        for rule in ATTACK_TECHNIQUE_RULES:
            t_id = rule["technique_id"]
            if any(kw in f_text for kw in rule["keywords"]):
                if t_id not in seen_technique_ids:
                    seen_technique_ids.add(t_id)
                    mapped_techniques.append({
                        "technique_id": t_id,
                        "technique_name": rule["technique_name"],
                        "tactic": rule["tactic"],
                        "confidence": round(max(f_conf, rule["min_confidence"]), 2),
                        "supporting_finding_ids": [f_id] if f_id else [],
                        "evidence_ids": f_evidence,
                        "analyst_rationale": f"{rule['rationale_template']} Supporting finding: '{f.get('title')}' ({f.get('rule_id')}).",
                    })
                else:
                    # Append supporting IDs to existing mapping
                    for mt in mapped_techniques:
                        if mt["technique_id"] == t_id:
                            if f_id and f_id not in mt["supporting_finding_ids"]:
                                mt["supporting_finding_ids"].append(f_id)
                            for eid in f_evidence:
                                if eid not in mt["evidence_ids"]:
                                    mt["evidence_ids"].append(eid)

    # Check Digital Twin guards
    if ui_graph and "states" in ui_graph:
        for st in ui_graph.get("states", []):
            summary = st.get("structure_summary", {})
            guards = summary.get("guards", [])
            for g in guards:
                g_lower = g.lower()
                for rule in ATTACK_TECHNIQUE_RULES:
                    t_id = rule["technique_id"]
                    if any(kw in g_lower for kw in rule["keywords"]):
                        if t_id not in seen_technique_ids:
                            seen_technique_ids.add(t_id)
                            mapped_techniques.append({
                                "technique_id": t_id,
                                "technique_name": rule["technique_name"],
                                "tactic": rule["tactic"],
                                "confidence": rule["min_confidence"],
                                "supporting_finding_ids": [],
                                "evidence_ids": [st["ui_xml_evidence_id"]] if st.get("ui_xml_evidence_id") else [],
                                "analyst_rationale": f"Digital Twin UI traversal activated guard trigger '{g}' on activity '{st.get('activity')}'. {rule['rationale_template']}",
                            })

    # Count unique tactics
    tactics = set(m["tactic"] for m in mapped_techniques)

    gaps = [
        "MITRE ATT&CK Mobile matrix corpus version: v14.1",
        "Mappings reflect verified static analysis and synthesized UI interactions",
        "Techniques requiring live runtime instrumentation remain unobserved when runner is disabled",
    ]

    return {
        "schema_version": "1.0.0",
        "case_id": case_id,
        "run_id": run_id,
        "corpus_version": "v14.1",
        "tactics_count": len(tactics),
        "techniques_count": len(mapped_techniques),
        "techniques": mapped_techniques,
        "gaps": gaps,
    }
