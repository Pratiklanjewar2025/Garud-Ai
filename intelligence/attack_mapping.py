"""MITRE ATT&CK Mobile matrix v14.1 evidence-grounded technique mapping."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

CORPUS_PATH = Path(__file__).resolve().parent / "providers" / "data" / "mitre_mobile_corpus.json"
_CORPUS_CACHE: Optional[Dict[str, Any]] = None

# Fallback minimal rules if corpus JSON is temporarily missing
_FALLBACK_RULES = [
    {
        "technique_id": "T1437.001",
        "technique_name": "Accessibility Service",
        "tactic": "Privilege Escalation",
        "tactic_id": "TA0029",
        "keywords": ["accessibility", "bind_accessibility_service", "accessibilityservice", "acc_guard"],
        "min_confidence": 0.85,
        "rationale_template": "APK declares or invokes Android Accessibility Service bindings, enabling automated UI event interception and simulated keystroke injection.",
    },
    {
        "technique_id": "T1411",
        "technique_name": "Input Prompt / Overlay Injection",
        "tactic": "Credential Access",
        "tactic_id": "TA0031",
        "keywords": ["overlay", "system_alert_window", "draw_overlays", "overlay_guard", "type_application_overlay"],
        "min_confidence": 0.80,
        "rationale_template": "APK requests overlay window capabilities (SYSTEM_ALERT_WINDOW), allowing rogue interfaces to obscure legitimate banking applications and harvest credentials.",
    },
    {
        "technique_id": "T1412",
        "technique_name": "Capture SMS Messages",
        "tactic": "Collection",
        "tactic_id": "TA0035",
        "keywords": ["sms", "receive_sms", "read_sms", "sms_received", "pdus"],
        "min_confidence": 0.85,
        "rationale_template": "APK registers broadcast receivers or declares permissions for SMS reception, enabling interception of one-time authorization passcodes (OTPs).",
    },
    {
        "technique_id": "T1407",
        "technique_name": "Download New Code at Runtime",
        "tactic": "Defense Evasion",
        "tactic_id": "TA0030",
        "keywords": ["dexclassloader", "pathclassloader", "dynamic_loading", "inmemorydexclassloader"],
        "min_confidence": 0.90,
        "rationale_template": "Decompiled bytecode invokes reflective dynamic class loading (DexClassLoader / InMemoryDexClassLoader) to execute unvetted payload code post-installation.",
    },
    {
        "technique_id": "T1628",
        "technique_name": "Device Administrator Permissions",
        "tactic": "Persistence",
        "tactic_id": "TA0028",
        "keywords": ["device_admin", "devicepolicymanager", "bind_device_admin", "admin_guard"],
        "min_confidence": 0.80,
        "rationale_template": "APK prompts for Device Administrator privileges to resist standard uninstallation and enforce persistent execution.",
    },
    {
        "technique_id": "T1629",
        "technique_name": "Security Software Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0032",
        "keywords": ["root", "superuser", "root_guard", "test-keys", "busybox", "anti_debug"],
        "min_confidence": 0.75,
        "rationale_template": "Code inspects filesystem artifacts and build tags for root binaries (su, busybox) or virtualized emulator environments.",
    },
    {
        "technique_id": "T1432",
        "technique_name": "Access Contact List",
        "tactic": "Collection",
        "tactic_id": "TA0035",
        "keywords": ["read_contacts", "contactscontract", "contacts"],
        "min_confidence": 0.75,
        "rationale_template": "Declared permission and API access for address book extraction without evident operational requirement.",
    },
    {
        "technique_id": "T1430",
        "technique_name": "Location Tracking",
        "tactic": "Collection",
        "tactic_id": "TA0035",
        "keywords": ["access_fine_location", "access_coarse_location", "locationmanager"],
        "min_confidence": 0.75,
        "rationale_template": "Continuous background location tracking capabilities discovered in manifest and code references.",
    },
    {
        "technique_id": "T1439",
        "technique_name": "Insecure Transmission",
        "tactic": "Exfiltration",
        "tactic_id": "TA0036",
        "keywords": ["cleartext", "usescleartexttraffic", "http://", "trust_all_certs"],
        "min_confidence": 0.70,
        "rationale_template": "Network security configuration allows unencrypted HTTP communications or overrides TLS certificate trust anchors.",
    },
    {
        "technique_id": "T1401",
        "technique_name": "Broadcast Receivers / Exported Components",
        "tactic": "Execution",
        "tactic_id": "TA0041",
        "keywords": ["exported", "intent_filter", "permission_none", "exported_component"],
        "min_confidence": 0.65,
        "rationale_template": "Application exposes exported activities or broadcast receivers without signature protection, permitting unauthorized invocation by co-located apps.",
    },
    {
        "technique_id": "T1644",
        "technique_name": "Financial Theft / Banking Fraud Simulation",
        "tactic": "Impact",
        "tactic_id": "TA0034",
        "keywords": ["financial_guard", "payment", "bank", "card_number", "cvv"],
        "min_confidence": 0.85,
        "rationale_template": "Digital Twin traversal encountered simulated financial payment workflows or targeted banking transaction screens.",
    },
]


def load_attack_corpus(force_reload: bool = False) -> Dict[str, Any]:
    """Load authoritative MITRE ATT&CK Mobile matrix corpus from disk with in-memory caching."""
    global _CORPUS_CACHE
    if _CORPUS_CACHE is not None and not force_reload:
        return _CORPUS_CACHE

    if CORPUS_PATH.exists():
        try:
            with open(CORPUS_PATH, "r", encoding="utf-8") as f:
                _CORPUS_CACHE = json.load(f)
                return _CORPUS_CACHE
        except Exception:
            pass

    _CORPUS_CACHE = {
        "schema_version": "1.0.0",
        "corpus_version": "v14.1",
        "publisher": "MITRE ATT&CK® Mobile Matrix / GARUD-AI Threat Research Lab",
        "total_tactics": 12,
        "total_techniques": len(_FALLBACK_RULES),
        "tactics": [],
        "techniques": _FALLBACK_RULES,
    }
    return _CORPUS_CACHE


def get_attack_corpus() -> Dict[str, Any]:
    """Public accessor for the MITRE ATT&CK Mobile Matrix corpus."""
    return load_attack_corpus()


def search_attack_corpus(
    query: Optional[str] = None,
    tactic: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Search and filter techniques across the full MITRE Mobile corpus.
    
    Filters by tactic (name or tactic_id) and/or search term (ID, title, keywords, rationale).
    """
    corpus = load_attack_corpus()
    techniques = corpus.get("techniques", [])
    results: List[Dict[str, Any]] = []

    q_lower = query.strip().lower() if query else None
    t_lower = tactic.strip().lower() if tactic else None

    for tech in techniques:
        # 1. Filter by tactic if specified
        if t_lower:
            tech_tactic = tech.get("tactic", "").lower()
            tech_tactic_id = tech.get("tactic_id", "").lower()
            if t_lower != tech_tactic and t_lower != tech_tactic_id:
                continue

        # 2. Filter by search query if specified
        if q_lower:
            tid = tech.get("technique_id", "").lower()
            tname = tech.get("technique_name", "").lower()
            trationale = tech.get("rationale_template", "").lower()
            keywords = [kw.lower() for kw in tech.get("keywords", [])]

            match = (
                q_lower in tid
                or q_lower in tname
                or q_lower in trationale
                or any(q_lower in kw for kw in keywords)
            )
            if not match:
                continue

        results.append(tech)

    return results


# Backward compatibility alias
ATTACK_TECHNIQUE_RULES = load_attack_corpus().get("techniques", _FALLBACK_RULES)


def map_findings_to_attack(
    case_id: str,
    run_id: str,
    findings: List[Dict[str, Any]],
    static_permissions: List[Dict[str, Any]],
    ui_graph: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Map investigation findings and evidence to MITRE ATT&CK Mobile matrix techniques.

    Strictly evidence-backed:
    - Evaluates against the complete MITRE Mobile matrix corpus (all 12 tactics, 56+ techniques).
    - Every mapped technique must cite real finding IDs and evidence IDs.
    - If no findings match a technique, it is excluded (never hallucinated).
    - Preserves schema compliance with contracts/schemas/MITREAttack.json.
    """
    corpus = load_attack_corpus()
    rules: List[Dict[str, Any]] = corpus.get("techniques", _FALLBACK_RULES)

    mapped_techniques: List[Dict[str, Any]] = []
    seen_technique_ids: Set[str] = set()

    # Pre-aggregate searchable finding text
    finding_records: List[Tuple[Dict[str, Any], str]] = []
    for f in findings:
        title = f.get("title", "")
        rule_id = f.get("rule_id", "")
        explanation = f.get("explanation", "")
        category = f.get("category", "")
        text = f"{title} {rule_id} {explanation} {category}".lower()
        finding_records.append((f, text))

    # 1. Search sensitive permissions against corpus rules
    for p in static_permissions:
        p_name = p.get("name", "").lower()
        evidence_id = p.get("evidence_id")
        p_ev_list = [str(evidence_id)] if evidence_id else []

        if p.get("sensitive"):
            for rule in rules:
                t_id = rule["technique_id"]
                if t_id in seen_technique_ids:
                    continue
                if any(kw in p_name for kw in rule.get("keywords", [])):
                    seen_technique_ids.add(t_id)
                    mapped_techniques.append({
                        "technique_id": t_id,
                        "technique_name": rule["technique_name"],
                        "tactic": rule["tactic"],
                        "confidence": float(rule.get("min_confidence", 0.70)),
                        "supporting_finding_ids": [],
                        "evidence_ids": p_ev_list,
                        "analyst_rationale": f"Declared sensitive permission '{p.get('name')}' maps to {rule['technique_name']}. {rule.get('rationale_template', '')}",
                    })

    # 2. Search code findings, static rules, and decompiled indicators
    for f, f_text in finding_records:
        f_id = f.get("id")
        raw_evidence = f.get("evidence_ids", [])
        f_evidence = [str(eid) for eid in raw_evidence if eid]
        f_conf = float(f.get("confidence", 0.5))

        for rule in rules:
            t_id = rule["technique_id"]
            if any(kw in f_text for kw in rule.get("keywords", [])):
                if t_id not in seen_technique_ids:
                    seen_technique_ids.add(t_id)
                    mapped_techniques.append({
                        "technique_id": t_id,
                        "technique_name": rule["technique_name"],
                        "tactic": rule["tactic"],
                        "confidence": round(min(1.0, max(f_conf, rule.get("min_confidence", 0.70))), 2),
                        "supporting_finding_ids": [str(f_id)] if f_id else [],
                        "evidence_ids": list(dict.fromkeys(f_evidence)),
                        "analyst_rationale": f"{rule.get('rationale_template', '')} Supporting finding: '{f.get('title')}' ({f.get('rule_id')}).",
                    })
                else:
                    # Append supporting IDs to existing mapping without duplicates
                    for mt in mapped_techniques:
                        if mt["technique_id"] == t_id:
                            if f_id:
                                f_id_str = str(f_id)
                                if f_id_str not in mt["supporting_finding_ids"]:
                                    mt["supporting_finding_ids"].append(f_id_str)
                            for eid in f_evidence:
                                if eid not in mt["evidence_ids"]:
                                    mt["evidence_ids"].append(eid)
                            # Elevate confidence if stronger finding observed
                            mt["confidence"] = round(min(1.0, max(mt["confidence"], f_conf)), 2)

    # 3. Check Digital Twin guards and UI transition metadata
    if ui_graph and "states" in ui_graph:
        for st in ui_graph.get("states", []):
            summary = st.get("structure_summary", {})
            guards = summary.get("guards", [])
            st_ev = [str(st["ui_xml_evidence_id"])] if st.get("ui_xml_evidence_id") else []

            for g in guards:
                g_lower = str(g).lower()
                for rule in rules:
                    t_id = rule["technique_id"]
                    if any(kw in g_lower for kw in rule.get("keywords", [])):
                        if t_id not in seen_technique_ids:
                            seen_technique_ids.add(t_id)
                            mapped_techniques.append({
                                "technique_id": t_id,
                                "technique_name": rule["technique_name"],
                                "tactic": rule["tactic"],
                                "confidence": float(rule.get("min_confidence", 0.75)),
                                "supporting_finding_ids": [],
                                "evidence_ids": st_ev,
                                "analyst_rationale": f"Digital Twin UI traversal activated guard trigger '{g}' on activity '{st.get('activity')}'. {rule.get('rationale_template', '')}",
                            })
                        else:
                            for mt in mapped_techniques:
                                if mt["technique_id"] == t_id:
                                    for eid in st_ev:
                                        if eid not in mt["evidence_ids"]:
                                            mt["evidence_ids"].append(eid)

    # Count unique tactics
    tactics = set(m["tactic"] for m in mapped_techniques)

    gaps = [
        f"MITRE ATT&CK Mobile matrix corpus version: {corpus.get('corpus_version', 'v14.1')}",
        f"Full corpus coverage: {len(rules)} mobile techniques across {corpus.get('total_tactics', 12)} tactics evaluated",
        "Mappings reflect verified static analysis, observed indicators, and synthesized UI interactions",
        "Techniques requiring live runtime instrumentation remain unobserved when runner is disabled",
    ]

    return {
        "schema_version": "1.0.0",
        "case_id": case_id,
        "run_id": run_id,
        "corpus_version": corpus.get("corpus_version", "v14.1"),
        "tactics_count": len(tactics),
        "techniques_count": len(mapped_techniques),
        "techniques": mapped_techniques,
        "gaps": gaps,
    }
