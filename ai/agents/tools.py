"""Read-only typed tools allowlist for multi-agent cybersecurity investigations.

Arbitrary shell execution, sandbox control, or direct database mutations are strictly prohibited.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional
from uuid import UUID

from ai.retrieval.query import search_rag_documents


def tool_get_manifest_and_identity(conn: Any, run_id: UUID) -> Dict[str, Any]:
    """Retrieve package metadata, target SDK, declared/sensitive permissions, and exported components."""
    row = conn.execute(
        "SELECT metadata, permissions, components FROM static_results WHERE run_id = %s;",
        (run_id,),
    ).fetchone()

    if not row or not row["metadata"]:
        return {"status": "unsupported", "reason": "Static results not found"}

    meta = row["metadata"]
    if isinstance(meta, str):
        meta = json.loads(meta)

    perms = row["permissions"]
    if isinstance(perms, str):
        perms = json.loads(perms)
    elif perms is None:
        perms = []

    comps = row["components"]
    if isinstance(comps, str):
        comps = json.loads(comps)
    elif comps is None:
        comps = []

    return {
        "status": "available",
        "package_name": meta.get("package_name"),
        "version_name": meta.get("version_name"),
        "min_sdk": meta.get("min_sdk"),
        "target_sdk": meta.get("target_sdk"),
        "permissions": perms,
        "components": comps,
    }


def tool_get_code_findings(conn: Any, run_id: UUID) -> List[Dict[str, Any]]:
    """Retrieve evidence-backed static code analysis findings, triggered rule IDs, and file citations."""
    rows = conn.execute(
        """
        SELECT f.id, f.rule_id, f.title, f.severity, f.explanation, f.observation_kind,
               COALESCE(array_agg(fe.evidence_id) FILTER (WHERE fe.evidence_id IS NOT NULL), '{}') AS evidence_ids
        FROM findings f
        LEFT JOIN finding_evidence fe ON fe.finding_id = f.id
        WHERE f.run_id = %s
        GROUP BY f.id
        ORDER BY f.created_at ASC;
        """,
        (run_id,),
    ).fetchall()

    return [
        {
            "finding_id": str(r["id"]),
            "rule_id": r["rule_id"],
            "title": r["title"],
            "severity": r["severity"],
            "description": r["explanation"],
            "evidence_ids": [str(e) for e in (r["evidence_ids"] or [])],
        }
        for r in rows
    ]


def tool_get_threat_intel_iocs(conn: Any, run_id: UUID) -> List[Dict[str, Any]]:
    """Retrieve normalized indicators of compromise (IOCs), C2 domains, IPs, and threat feed verdicts."""
    rows = conn.execute(
        """
        SELECT i.id, i.kind, i.canonical_value, i.source_kind
        FROM iocs i
        WHERE i.run_id = %s;
        """,
        (run_id,),
    ).fetchall()

    results = []
    for r in rows:
        enrich = conn.execute(
            "SELECT verdict, threat_family, metadata FROM threat_intel_cache WHERE ioc_kind = %s AND canonical_value = %s;",
            (r["kind"], r["canonical_value"]),
        ).fetchone()
        results.append({
            "ioc_id": str(r["id"]),
            "kind": r["kind"],
            "value": r["canonical_value"],
            "source_kind": r["source_kind"],
            "enrichment": {
                "verdict": enrich["verdict"] if enrich else "unknown",
                "threat_family": enrich["threat_family"] if enrich else None,
                "metadata": enrich["metadata"] if enrich else {},
            },
            "evidence_id": None,
        })
    return results


def tool_get_malware_dna(conn: Any, run_id: UUID) -> Dict[str, Any]:
    """Retrieve 64-dimensional Malware DNA profile, feature availability mask, and human-readable feature map."""
    row = conn.execute(
        """
        SELECT dimensions, feature_vector, feature_map, availability_mask
        FROM dna_profiles
        WHERE run_id = %s;
        """,
        (run_id,),
    ).fetchone()

    if not row:
        return {"status": "unsupported", "reason": "Malware DNA profile not generated"}

    fmap = row["feature_map"]
    if isinstance(fmap, str):
        fmap = json.loads(fmap)

    amask = row["availability_mask"]
    if isinstance(amask, str):
        amask = json.loads(amask)

    vec = row["feature_vector"]
    if isinstance(vec, str):
        vec = json.loads(vec)

    return {
        "status": "available",
        "dimensions": row["dimensions"],
        "feature_vector": vec,
        "feature_map": fmap,
        "availability_mask": amask,
    }


def tool_query_cyber_rag(
    conn: Any,
    query_text: str,
    case_id: Optional[UUID] = None,
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """Search cybersecurity knowledge base (MITRE ATT&CK Mobile, threat actor profiles, historical memory)."""
    return search_rag_documents(conn=conn, query_text=query_text, case_id=case_id, limit=limit)


def tool_get_campaign_correlation(
    conn: Any,
    case_id: UUID,
    run_id: UUID,
    sample_sha256: str,
    c2_domains: List[str],
    c2_ips: List[str],
    cert_fingerprints: List[str],
) -> Dict[str, Any]:
    """Correlate the investigation against historical cases to detect campaigns and infrastructure reuse.

    Matches shared C2 infrastructure, signing certificates, and DNA similarity.
    Does NOT treat generic permissions or common Android libraries as correlation proof.
    """
    # 1. Check for shared C2 infrastructure across historical investigations
    shared_c2_cases: List[Dict[str, Any]] = []
    if c2_domains or c2_ips:
        all_indicators = list(set(c2_domains + c2_ips))
        rows = conn.execute(
            """
            SELECT DISTINCT c.id AS case_id, i.id AS investigation_id, ioc.canonical_value, ioc.kind
            FROM iocs ioc
            JOIN analysis_runs r ON r.id = ioc.run_id
            JOIN cases c ON c.id = r.case_id
            JOIN investigations i ON i.case_id = c.id
            WHERE ioc.canonical_value = ANY(%s) AND r.id != %s;
            """,
            (all_indicators, run_id),
        ).fetchall()

        for r in rows:
            shared_c2_cases.append({
                "case_id": str(r["case_id"]),
                "investigation_id": str(r["investigation_id"]),
                "indicator": r["canonical_value"],
                "kind": r["kind"],
            })

    # 2. Check for shared signing certificate across historical investigations
    shared_cert_cases: List[Dict[str, Any]] = []
    if cert_fingerprints:
        rows = conn.execute(
            """
            SELECT DISTINCT c.id AS case_id, i.id AS investigation_id, cert.fingerprint_sha256
            FROM certificates cert
            JOIN analysis_runs r ON r.id = cert.run_id
            JOIN cases c ON c.id = r.case_id
            JOIN investigations i ON i.case_id = c.id
            WHERE cert.fingerprint_sha256 = ANY(%s) AND r.id != %s;
            """,
            (cert_fingerprints, run_id),
        ).fetchall()

        for r in rows:
            shared_cert_cases.append({
                "case_id": str(r["case_id"]),
                "investigation_id": str(r["investigation_id"]),
                "certificate_fingerprint": r["fingerprint_sha256"],
            })

    # 3. Check for DNA variants (similarity >= 0.85) from dna_profiles
    variant_cases: List[Dict[str, Any]] = []
    dna_row = conn.execute("SELECT feature_vector FROM dna_profiles WHERE run_id = %s;", (run_id,)).fetchone()
    if dna_row:
        vec_str = dna_row["feature_vector"]
        if isinstance(vec_str, list):
            vec_str = "[" + ",".join(str(x) for x in vec_str) + "]"
        rows = conn.execute(
            """
            SELECT
                c.id AS case_id,
                i.id AS investigation_id,
                s.sha256,
                ROUND((1 - (dp.feature_vector <=> %s::vector))::numeric, 4) AS similarity_score
            FROM dna_profiles dp
            JOIN cases c ON c.id = dp.case_id
            JOIN apk_samples s ON s.id = dp.sample_id
            JOIN investigations i ON i.case_id = c.id
            WHERE dp.run_id != %s
            ORDER BY dp.feature_vector <=> %s::vector
            LIMIT 5;
            """,
            (vec_str, run_id, vec_str),
        ).fetchall()

        for r in rows:
            sim = float(r["similarity_score"])
            if sim >= 0.85:
                variant_cases.append({
                    "case_id": str(r["case_id"]),
                    "investigation_id": str(r["investigation_id"]),
                    "sample_sha256": r["sha256"],
                    "similarity_score": sim,
                })

    is_clustered = len(shared_c2_cases) > 0 or len(shared_cert_cases) > 0 or len(variant_cases) > 0

    return {
        "is_clustered": is_clustered,
        "shared_c2_cases": shared_c2_cases,
        "shared_cert_cases": shared_cert_cases,
        "variant_cases": variant_cases,
    }

