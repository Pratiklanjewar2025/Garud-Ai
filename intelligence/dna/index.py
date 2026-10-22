"""Malware DNA similarity calculation, explainable feature comparison, and pgvector nearest-neighbor search."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID

from intelligence.dna.features import VECTOR_DIMENSIONS


def _jaccard_similarity(set_a: Set[str], set_b: Set[str]) -> float:
    """Calculate Jaccard similarity index between two sets."""
    if not set_a and not set_b:
        return 1.0  # Both empty -> identical feature absence
    if not set_a or not set_b:
        return 0.0
    intersection = len(set_a.intersection(set_b))
    union = len(set_a.union(set_b))
    return round(intersection / max(1, union), 4)


def vector_cosine_similarity(vec_a: List[float], vec_b: List[float]) -> float:
    """Compute cosine similarity between two normalized vectors."""
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    return max(0.0, min(1.0, round(dot, 4)))


def compute_feature_contributions(
    map_a: Dict[str, Any],
    map_b: Dict[str, Any],
) -> Tuple[Dict[str, float], List[str], List[str]]:
    """Compute sub-component similarity scores and explainable shared/differing feature lists."""
    shared_features: List[str] = []
    differing_features: List[str] = []

    # 1. Permissions comparison
    perms_a = set(map_a.get("sensitive_permissions", []) or map_a.get("declared_permissions", []))
    perms_b = set(map_b.get("sensitive_permissions", []) or map_b.get("declared_permissions", []))
    perm_sim = _jaccard_similarity(perms_a, perms_b)

    common_perms = perms_a.intersection(perms_b)
    for p in sorted(common_perms):
        shared_features.append(f"Shared Sensitive Permission: {p}")
    only_a_perms = perms_a - perms_b
    for p in sorted(only_a_perms):
        differing_features.append(f"Permission in Target Only: {p}")
    only_b_perms = perms_b - perms_a
    for p in sorted(only_b_perms):
        differing_features.append(f"Permission in Candidate Only: {p}")

    # 2. Code & API capabilities comparison
    rules_a = set(map_a.get("code_rules", []))
    rules_b = set(map_b.get("code_rules", []))
    code_sim = _jaccard_similarity(rules_a, rules_b)

    common_rules = rules_a.intersection(rules_b)
    for r in sorted(common_rules):
        shared_features.append(f"Shared Code Signature: {r}")
    only_a_rules = rules_a - rules_b
    for r in sorted(only_a_rules):
        differing_features.append(f"Code Hit in Target Only: {r}")
    only_b_rules = rules_b - rules_a
    for r in sorted(only_b_rules):
        differing_features.append(f"Code Hit in Candidate Only: {r}")

    # 3. Certificate & signing lineage comparison
    certs_a = map_a.get("certificates", [])
    certs_b = map_b.get("certificates", [])
    cert_sim = 0.0

    if certs_a and certs_b:
        fp_a = certs_a[0].get("fingerprint_sha256", "")
        fp_b = certs_b[0].get("fingerprint_sha256", "")
        subj_a = certs_a[0].get("subject", "")
        subj_b = certs_b[0].get("subject", "")

        if fp_a and fp_b and fp_a == fp_b:
            cert_sim = 1.0
            shared_features.append(f"Identical Signer Certificate (SHA-256 {fp_a[:16]}…)")
        elif subj_a and subj_b and subj_a == subj_b:
            cert_sim = 0.70
            shared_features.append(f"Matching Certificate Subject Lineage ({subj_a})")
            differing_features.append("Signer Fingerprint Differs (Key Rotation or Repackage)")
        else:
            cert_sim = 0.0
            differing_features.append("Distinct Signer Certificates")
    elif not certs_a and not certs_b:
        cert_sim = 1.0

    # 4. Native binaries & architecture comparison
    arch_a = set(map_a.get("native_architectures", []))
    arch_b = set(map_b.get("native_architectures", []))
    native_sim = _jaccard_similarity(arch_a, arch_b)

    common_archs = arch_a.intersection(arch_b)
    for ar in sorted(common_archs):
        shared_features.append(f"Shared Native Architecture: {ar}")

    # 5. Threat Intel & MITRE ATT&CK comparison
    mitre_a = set(map_a.get("mitre_techniques", []))
    mitre_b = set(map_b.get("mitre_techniques", []))
    fam_a = set(map_a.get("ioc_summary", {}).get("threat_families", []))
    fam_b = set(map_b.get("ioc_summary", {}).get("threat_families", []))

    threat_sim = round((_jaccard_similarity(mitre_a, mitre_b) * 0.7) + (_jaccard_similarity(fam_a, fam_b) * 0.3), 4)

    common_techs = mitre_a.intersection(mitre_b)
    for t in sorted(common_techs):
        shared_features.append(f"Shared MITRE Technique: {t}")
    common_fams = fam_a.intersection(fam_b)
    for f in sorted(common_fams):
        shared_features.append(f"Shared Threat Family: {f}")

    contributions = {
        "permissions": round(perm_sim, 2),
        "code_capabilities": round(code_sim, 2),
        "certificate_lineage": round(cert_sim, 2),
        "native_binaries": round(native_sim, 2),
        "threat_and_mitre": round(threat_sim, 2),
    }

    return contributions, shared_features, differing_features


def classify_relationship(
    similarity_score: float,
    is_same_hash: bool,
    cert_lineage_sim: float,
) -> str:
    """Classify the relationship between two APK samples based on calibrated metrics."""
    if is_same_hash or (similarity_score >= 0.98 and cert_lineage_sim >= 0.99):
        return "EXACT_MATCH"
    if similarity_score >= 0.80:
        return "LIKELY_VARIANT"
    if similarity_score >= 0.50:
        return "RELATED_CAPABILITY"
    return "DISTANT_OR_UNRELATED"


def search_similar_samples(
    conn: Any,
    target_case_id: UUID,
    target_run_id: UUID,
    target_sample_sha256: str,
    target_vector: List[float],
    target_map: Dict[str, Any],
    limit: int = 10,
) -> Dict[str, Any]:
    """Execute pgvector nearest-neighbor search and produce explainable similarity results."""
    vec_str = "[" + ",".join(str(x) for x in target_vector) + "]"

    query = """
        SELECT 
            p.id AS profile_id,
            p.sample_id,
            p.case_id,
            p.run_id,
            p.feature_vector::text AS vector_text,
            p.feature_map,
            s.sha256 AS sample_sha256,
            COALESCE(s.package_name, 'unknown') AS package_name,
            1 - (p.feature_vector <=> %s::vector) AS cosine_similarity
        FROM dna_profiles p
        JOIN apk_samples s ON s.id = p.sample_id
        WHERE p.run_id != %s
        ORDER BY p.feature_vector <=> %s::vector
        LIMIT %s;
    """

    rows = conn.execute(query, (vec_str, target_run_id, vec_str, limit)).fetchall()
    similar_list: List[Dict[str, Any]] = []

    for r in rows:
        row = dict(r)
        sim_score = max(0.0, min(1.0, float(row["cosine_similarity"])))
        sim_pct = int(round(sim_score * 100))

        candidate_map = row["feature_map"] if isinstance(row["feature_map"], dict) else json.loads(row["feature_map"])
        is_same_hash = (row["sample_sha256"].lower() == target_sample_sha256.lower())

        contributions, shared, differing = compute_feature_contributions(target_map, candidate_map)
        rel_type = classify_relationship(sim_score, is_same_hash, contributions["certificate_lineage"])

        # Check historical analyst review on this candidate
        rev = conn.execute(
            "SELECT verdict, is_false_positive FROM finding_reviews WHERE sample_id=%s ORDER BY created_at DESC LIMIT 1",
            (row["sample_id"],),
        ).fetchone()

        hist_verdict = "unreviewed"
        if rev:
            hist_verdict = "false_positive" if rev["is_false_positive"] else rev["verdict"]

        candidate_fams = candidate_map.get("ioc_summary", {}).get("threat_families", [])
        threat_fam = candidate_fams[0] if candidate_fams else None

        similar_list.append({
            "sample_id": str(row["sample_id"]),
            "case_id": str(row["case_id"]),
            "run_id": str(row["run_id"]),
            "sample_sha256": row["sample_sha256"],
            "package_name": row["package_name"],
            "similarity_score": round(sim_score, 4),
            "similarity_percentage": sim_pct,
            "relationship_type": rel_type,
            "is_exact_match": rel_type == "EXACT_MATCH",
            "feature_contributions": contributions,
            "shared_features": shared[:15],
            "differing_features": differing[:15],
            "historical_verdict": hist_verdict,
            "threat_family": threat_fam,
            "similarity_verdict_note": "Similarity indicates shared structural lineage or capabilities. It does not independently prove malicious intent without confirmed evidence.",
        })

    return {
        "schema_version": "1.0.0",
        "target_case_id": str(target_case_id),
        "target_run_id": str(target_run_id),
        "target_sample_sha256": target_sample_sha256,
        "total_candidates_searched": len(similar_list),
        "similar_samples": similar_list,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

