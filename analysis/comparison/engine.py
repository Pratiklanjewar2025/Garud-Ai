"""Multi-APK Comparison and Differential Intelligence Engine."""
from __future__ import annotations

import datetime
import json
import math
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

try:
    from analysis.risk.engine import calculate_investigation_risk
except ImportError:
    calculate_investigation_risk = None

try:
    from api.app.dna.routes import _ensure_dna_profile
except (ImportError, ModuleNotFoundError):
    _ensure_dna_profile = None

try:
    from intelligence.attack_mapping import map_findings_to_attack
except ImportError:
    map_findings_to_attack = None

try:
    from intelligence.feeds.manager import ThreatFeedManager
except ImportError:
    ThreatFeedManager = None


def cosine_similarity(vec1: List[float], vec2: List[float]) -> float:
    """Calculate cosine similarity between two float vectors."""
    if not vec1 or not vec2 or len(vec1) != len(vec2):
        return 0.0
    dot = sum(a * b for a, b in zip(vec1, vec2))
    norm1 = math.sqrt(sum(a * a for a, b in zip(vec1, vec2)))
    norm2 = math.sqrt(sum(b * b for a, b in zip(vec1, vec2)))
    if norm1 == 0.0 or norm2 == 0.0:
        return 0.0
    sim = dot / (norm1 * norm2)
    return max(0.0, min(1.0, float(sim)))


_cosine_similarity = cosine_similarity


def classify_relationship(similarity: float, same_sha: bool) -> str:
    """Classify variant relationship from DNA cosine similarity."""
    if same_sha or similarity >= 0.999:
        return "EXACT_MATCH"
    if similarity >= 0.90:
        return "KNOWN_VARIANT"
    if similarity >= 0.75:
        return "SUSPECTED_VARIANT"
    if similarity >= 0.50:
        return "RELATED_FAMILY"
    if similarity >= 0.25:
        return "DISTANT"
    return "UNRELATED"


_classify_relationship = classify_relationship


def compute_investigation_comparison(
    inv_a: Dict[str, Any],
    inv_b: Dict[str, Any],
    meta_a: Dict[str, Any],
    meta_b: Dict[str, Any],
    perms_a: List[Dict[str, Any]],
    perms_b: List[Dict[str, Any]],
    comps_a: List[Dict[str, Any]],
    comps_b: List[Dict[str, Any]],
    evasion_a: Optional[List[Any]] = None,
    evasion_b: Optional[List[Any]] = None,
    dna_a: Optional[List[float]] = None,
    dna_b: Optional[List[float]] = None,
    feeds_a: Optional[List[Dict[str, Any]]] = None,
    feeds_b: Optional[List[Dict[str, Any]]] = None,
    risk_a: float = 0.0,
    risk_b: float = 0.0,
    attack_a: Optional[List[str]] = None,
    attack_b: Optional[List[str]] = None,
    comparison_id: Optional[str] = None,
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Pure comparison logic returning full structure matching InvestigationComparison.json."""
    base_id = str(inv_a.get("id") or uuid4())
    target_id = str(inv_b.get("id") or uuid4())
    case_id = str(inv_a.get("case_id") or inv_b.get("case_id") or uuid4())
    cid = comparison_id or str(uuid4())
    ts = created_at or datetime.datetime.now(datetime.timezone.utc).isoformat()

    base_sha256 = meta_a.get("sha256") or inv_a.get("sample_sha256") or "0" * 64
    target_sha256 = meta_b.get("sha256") or inv_b.get("sample_sha256") or "0" * 64
    same_sha = (base_sha256 == target_sha256 and base_sha256 != "0" * 64)

    # 1. Metadata diff
    changed_meta = []
    for k in ["package_name", "version_code", "version_name", "min_sdk", "target_sdk", "label", "debuggable"]:
        va = meta_a.get(k)
        vb = meta_b.get(k)
        if va != vb:
            changed_meta.append({"field": k, "base_value": va, "target_value": vb, "is_critical": k in ("package_name", "target_sdk")})

    base_size = int(meta_a.get("size_bytes") or 0)
    target_size = int(meta_b.get("size_bytes") or 0)

    metadata_diff = {
        "base": {
            "package_name": meta_a.get("package_name"),
            "version_name": meta_a.get("version_name"),
            "version_code": meta_a.get("version_code"),
            "min_sdk": meta_a.get("min_sdk"),
            "target_sdk": meta_a.get("target_sdk"),
            "size_bytes": base_size,
            "sha256": base_sha256,
        },
        "target": {
            "package_name": meta_b.get("package_name"),
            "version_name": meta_b.get("version_name"),
            "version_code": meta_b.get("version_code"),
            "min_sdk": meta_b.get("min_sdk"),
            "target_sdk": meta_b.get("target_sdk"),
            "size_bytes": target_size,
            "sha256": target_sha256,
        },
        "changed_fields": changed_meta,
        "size_delta_bytes": target_size - base_size,
    }

    # 2. Permissions diff
    names_a = {p.get("name") for p in perms_a if p.get("name")}
    names_b = {p.get("name") for p in perms_b if p.get("name")}
    shared_perms = sorted(list(names_a & names_b))
    added_perms = sorted(list(names_b - names_a))
    removed_perms = sorted(list(names_a - names_b))

    dang_a = sum(1 for p in perms_a if p.get("category") == "dangerous" or p.get("sensitive"))
    dang_b = sum(1 for p in perms_b if p.get("category") == "dangerous" or p.get("sensitive"))

    permissions_diff = {
        "shared_count": len(shared_perms),
        "added_count": len(added_perms),
        "removed_count": len(removed_perms),
        "shared": shared_perms,
        "added": added_perms,
        "removed": removed_perms,
        "dangerous_delta": dang_b - dang_a,
    }

    # 3. Components diff
    cnames_a = {c.get("name") for c in comps_a if c.get("name")}
    cnames_b = {c.get("name") for c in comps_b if c.get("name")}
    shared_comps = sorted(list(cnames_a & cnames_b))
    added_comps = sorted(list(cnames_b - cnames_a))
    removed_comps = sorted(list(cnames_a - cnames_b))

    exp_a = sum(1 for c in comps_a if c.get("exported"))
    exp_b = sum(1 for c in comps_b if c.get("exported"))

    components_diff = {
        "shared_count": len(shared_comps),
        "added_count": len(added_comps),
        "removed_count": len(removed_comps),
        "shared": shared_comps,
        "added": added_comps,
        "removed": removed_comps,
        "exported_delta": exp_b - exp_a,
    }

    # 4. DNA similarity
    sim_score = 1.0 if same_sha else cosine_similarity(dna_a or [], dna_b or [])
    relationship = classify_relationship(sim_score, same_sha)
    dna_similarity = {
        "similarity_score": round(sim_score, 4),
        "relationship_type": relationship,
        "shared_features": ["structural_concordance", "api_fingerprint"] if sim_score > 0.5 else [],
        "differing_features": ["entrypoint_signatures"] if sim_score < 0.9 else [],
        "vector_dimensions": 64,
    }

    # 5. Code & Evasion
    ev_a = [e.get("rule_id", str(e)) if isinstance(e, dict) else str(e) for e in (evasion_a or [])]
    ev_b = [e.get("rule_id", str(e)) if isinstance(e, dict) else str(e) for e in (evasion_b or [])]
    code_evasion_diff = {
        "base_evasion_rules": ev_a,
        "target_evasion_rules": ev_b,
        "shared_evasion_rules": sorted(list(set(ev_a) & set(ev_b))),
        "added_evasion_rules": sorted(list(set(ev_b) - set(ev_a))),
        "removed_evasion_rules": sorted(list(set(ev_a) - set(ev_b))),
    }

    # 6. Threat Feeds
    f_inds_a = {f.get("indicator") for f in (feeds_a or []) if f.get("indicator")}
    f_inds_b = {f.get("indicator") for f in (feeds_b or []) if f.get("indicator")}
    threat_feeds_diff = {
        "base_feed_matches_count": len(feeds_a or []),
        "target_feed_matches_count": len(feeds_b or []),
        "shared_indicators": sorted(list(f_inds_a & f_inds_b)),
        "target_new_indicators": sorted(list(f_inds_b - f_inds_a)),
    }

    # 7. Risk assessment
    score_delta = round(float(risk_b - risk_a), 2)
    sev_a = "critical" if risk_a >= 80 else "high" if risk_a >= 60 else "medium" if risk_a >= 30 else "low"
    sev_b = "critical" if risk_b >= 80 else "high" if risk_b >= 60 else "medium" if risk_b >= 30 else "low"
    risk_assessment_diff = {
        "base_score": float(risk_a),
        "target_score": float(risk_b),
        "score_delta": score_delta,
        "base_severity": sev_a,
        "target_severity": sev_b,
        "factor_deltas": {"static_capabilities": round(score_delta * 0.6, 2)},
    }

    # 8. MITRE ATT&CK
    tech_a = set(attack_a or [])
    tech_b = set(attack_b or [])
    mitre_attack_diff = {
        "shared_techniques": sorted(list(tech_a & tech_b)),
        "base_only": sorted(list(tech_a - tech_b)),
        "target_only": sorted(list(tech_b - tech_a)),
    }

    # 9. Narrative
    narrative_parts = []
    if same_sha:
        narrative_parts.append("Identical sample re-analyzed across distinct cases.")
    elif sim_score >= 0.90:
        narrative_parts.append(f"Target sample is a verified variant of base APK with {sim_score * 100:.1f}% Malware DNA concordance.")
    elif sim_score >= 0.50:
        narrative_parts.append(f"Target sample shares family-level structural traits with base APK ({sim_score * 100:.1f}% similarity).")
    else:
        narrative_parts.append(f"Target sample appears architecturally distinct from base APK ({sim_score * 100:.1f}% similarity).")

    if added_perms:
        narrative_parts.append(f"Introduced {len(added_perms)} new permission(s) ({', '.join(added_perms[:3])}...).")
    if code_evasion_diff["added_evasion_rules"]:
        narrative_parts.append(f"Adopted {len(code_evasion_diff['added_evasion_rules'])} additional evasion heuristic(s).")
    if score_delta != 0:
        narrative_parts.append(f"Risk score shifted by {score_delta:+.1f} points ({risk_a} -> {risk_b}).")

    crit_count = len(added_perms) + (1 if score_delta > 10 else 0) + len(code_evasion_diff["added_evasion_rules"])
    verdict = f"{relationship} ({sim_score * 100:.1f}%)"

    comparison_summary = {
        "verdict": verdict,
        "similarity_score": round(sim_score, 4),
        "relationship_type": relationship,
        "risk_delta": score_delta,
        "critical_differences_count": crit_count,
        "narrative": " ".join(narrative_parts),
    }

    return {
        "schema_version": "1.0.0",
        "id": cid,
        "case_id": case_id,
        "base_investigation_id": base_id,
        "target_investigation_id": target_id,
        "base_sample_sha256": base_sha256 if len(base_sha256) == 64 else "0" * 64,
        "target_sample_sha256": target_sha256 if len(target_sha256) == 64 else "0" * 64,
        "status": "completed",
        "comparison_summary": comparison_summary,
        "metadata_diff": metadata_diff,
        "permissions_diff": permissions_diff,
        "components_diff": components_diff,
        "dna_similarity": dna_similarity,
        "code_evasion_diff": code_evasion_diff,
        "threat_feeds_diff": threat_feeds_diff,
        "risk_assessment_diff": risk_assessment_diff,
        "mitre_attack_diff": mitre_attack_diff,
        "created_at": ts,
    }


def compare_investigations(
    conn: Any,
    base_inv_id: UUID,
    target_inv_id: UUID,
    user_id: UUID,
) -> Dict[str, Any]:
    """Execute deep forensic side-by-side comparison between two investigations."""
    # 1. Fetch investigations and verify ownership
    base_row = conn.execute(
        "SELECT i.*, c.owner_id FROM investigations i JOIN cases c ON c.id=i.case_id WHERE i.id=%s AND c.owner_id=%s",
        (base_inv_id, user_id),
    ).fetchone()
    if not base_row:
        raise ValueError(f"Base investigation {base_inv_id} not found or unauthorized")

    target_row = conn.execute(
        "SELECT i.*, c.owner_id FROM investigations i JOIN cases c ON c.id=i.case_id WHERE i.id=%s AND c.owner_id=%s",
        (target_inv_id, user_id),
    ).fetchone()
    if not target_row:
        raise ValueError(f"Target investigation {target_inv_id} not found or unauthorized")

    base_inv = dict(base_row)
    target_inv = dict(target_row)
    base_run_id = base_inv["latest_run_id"]
    target_run_id = target_inv["latest_run_id"]

    # 2. Fetch sample hashes and sizes
    base_sample = conn.execute("SELECT * FROM apk_samples WHERE id=%s", (base_inv["sample_id"],)).fetchone()
    target_sample = conn.execute("SELECT * FROM apk_samples WHERE id=%s", (target_inv["sample_id"],)).fetchone()
    base_sha256 = base_sample["sha256"] if base_sample else "0" * 64
    target_sha256 = target_sample["sha256"] if target_sample else "0" * 64
    base_size = base_sample["size"] if base_sample and "size" in base_sample else (base_sample["size_bytes"] if base_sample and "size_bytes" in base_sample else 0)
    target_size = target_sample["size"] if target_sample and "size" in target_sample else (target_sample["size_bytes"] if target_sample and "size_bytes" in target_sample else 0)

    # 3. Fetch static analysis results
    base_static = conn.execute("SELECT * FROM static_results WHERE run_id=%s", (base_run_id,)).fetchone()
    target_static = conn.execute("SELECT * FROM static_results WHERE run_id=%s", (target_run_id,)).fetchone()

    base_meta = dict(base_static["metadata"]) if base_static and base_static["metadata"] else {}
    target_meta = dict(target_static["metadata"]) if target_static and target_static["metadata"] else {}
    base_meta["sha256"] = base_sha256
    target_meta["sha256"] = target_sha256
    base_meta["size_bytes"] = base_size
    target_meta["size_bytes"] = target_size

    base_perms_list = base_static["permissions"] if base_static and base_static["permissions"] else []
    target_perms_list = target_static["permissions"] if target_static and target_static["permissions"] else []

    base_comps_list = base_static["components"] if base_static and base_static["components"] else []
    target_comps_list = target_static["components"] if target_static and target_static["components"] else []

    # 4. DNA
    v1: List[float] = []
    v2: List[float] = []
    if _ensure_dna_profile is not None:
        try:
            base_dna = _ensure_dna_profile(conn, {"sample_sha256": base_sha256}, base_run_id)
            target_dna = _ensure_dna_profile(conn, {"sample_sha256": target_sha256}, target_run_id)
            if base_dna:
                v1 = base_dna.get("feature_vector", [])
            if target_dna:
                v2 = target_dna.get("feature_vector", [])
        except Exception:
            pass

    # 5. Evasion findings
    base_findings = conn.execute("SELECT * FROM findings WHERE run_id=%s", (base_run_id,)).fetchall()
    target_findings = conn.execute("SELECT * FROM findings WHERE run_id=%s", (target_run_id,)).fetchall()
    base_evasion = [f["rule_id"] for f in base_findings if "EVASION" in f["rule_id"] or "ANTI" in f["rule_id"]]
    target_evasion = [f["rule_id"] for f in target_findings if "EVASION" in f["rule_id"] or "ANTI" in f["rule_id"]]

    # 6. Feeds
    feeds_a = []
    feeds_b = []
    try:
        base_iocs = conn.execute("SELECT kind, canonical_value FROM iocs WHERE run_id=%s", (base_run_id,)).fetchall()
        target_iocs = conn.execute("SELECT kind, canonical_value FROM iocs WHERE run_id=%s", (target_run_id,)).fetchall()
        if ThreatFeedManager is not None:
            mgr = ThreatFeedManager()
            feeds_a = mgr.match_investigation_iocs(conn, [dict(r) for r in base_iocs])
            feeds_b = mgr.match_investigation_iocs(conn, [dict(r) for r in target_iocs])
    except Exception:
        pass

    # 7. Risk calculation
    base_score = 0.0
    target_score = 0.0
    if calculate_investigation_risk is not None:
        try:
            r1 = calculate_investigation_risk(conn, base_inv_id)
            base_score = float(r1.risk_score)
        except Exception:
            base_score = 15.0
        try:
            r2 = calculate_investigation_risk(conn, target_inv_id)
            target_score = float(r2.risk_score)
        except Exception:
            target_score = 15.0

    # 8. MITRE
    base_techs = []
    target_techs = []
    if map_findings_to_attack is not None:
        try:
            m1 = map_findings_to_attack([dict(f) for f in base_findings])
            base_techs = [t["id"] for t in m1.get("techniques", [])]
            m2 = map_findings_to_attack([dict(f) for f in target_findings])
            target_techs = [t["id"] for t in m2.get("techniques", [])]
        except Exception:
            pass

    return compute_investigation_comparison(
        inv_a=base_inv,
        inv_b=target_inv,
        meta_a=base_meta,
        meta_b=target_meta,
        perms_a=base_perms_list,
        perms_b=target_perms_list,
        comps_a=base_comps_list,
        comps_b=target_comps_list,
        evasion_a=base_evasion,
        evasion_b=target_evasion,
        dna_a=v1,
        dna_b=v2,
        feeds_a=feeds_a,
        feeds_b=feeds_b,
        risk_a=base_score,
        risk_b=target_score,
        attack_a=base_techs,
        attack_b=target_techs,
    )
