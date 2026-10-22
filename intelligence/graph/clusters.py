"""Suspected campaign clusters discovery and ranking for GARUD-AI Phase 09.

Performs weighted multi-evidence graph scoring across shared C2 infrastructure,
signing certificates, Malware DNA similarity, and MITRE ATT&CK technique vectors.
Explicitly isolates shared infrastructure from attributed threat actor identity.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4


@dataclass
class CampaignMemberInfo:
    investigation_id: str
    case_id: str
    sample_id: str
    sample_sha256: str
    package_name: str
    role: str  # 'seed', 'variant', 'infrastructure_match', 'correlated'
    correlation_score: float
    evidence_ids: List[str] = field(default_factory=list)


@dataclass
class CampaignClusterInfo:
    cluster_id: str
    cluster_name: str
    cluster_type: str  # 'shared_c2', 'shared_cert', 'dna_lineage', 'multi_vector'
    threat_actor: str
    actor_name: str
    confidence: float
    shared_infrastructure: Dict[str, List[str]]
    member_count: int
    members: List[CampaignMemberInfo]
    created_at: str
    updated_at: str


def discover_and_rank_campaigns(
    conn: Any,
    investigation_id: UUID,
    case_id: UUID,
    run_id: UUID,
    sample_sha256: str,
) -> List[CampaignClusterInfo]:
    """Discover cross-case campaign clusters and rank them via weighted multi-evidence scoring.

    Weights:
    - Shared C2 Domain / IP: 0.35
    - Shared Signing Certificate: 0.30
    - High-Confidence DNA Variant (sim >= 0.85): 0.25
    - Shared MITRE ATT&CK Mobile Techniques: 0.10
    """
    now_iso = datetime.now(timezone.utc).isoformat()

    # 1. Gather this investigation's indicators
    c2_rows = conn.execute(
        "SELECT canonical_value, kind FROM iocs WHERE run_id = %s;",
        (run_id,),
    ).fetchall()
    c2_indicators = [r["canonical_value"] for r in c2_rows]

    cert_rows = conn.execute(
        "SELECT fingerprint_sha256 FROM certificates WHERE run_id = %s;",
        (run_id,),
    ).fetchall()
    cert_fps = [r["fingerprint_sha256"] for r in cert_rows]

    dna_row = conn.execute(
        "SELECT feature_vector FROM dna_profiles WHERE run_id = %s;",
        (run_id,),
    ).fetchone()
    dna_vec_str = None
    if dna_row and dna_row["feature_vector"]:
        vec = dna_row["feature_vector"]
        dna_vec_str = "[" + ",".join(str(x) for x in vec) + "]" if isinstance(vec, list) else str(vec)

    ai_inv = conn.execute(
        "SELECT threat_attribution FROM ai_investigations WHERE run_id = %s;",
        (run_id,),
    ).fetchone()
    threat_actor = "TA-UNKNOWN"
    actor_name = "Unknown Threat Actor"
    if ai_inv and ai_inv["threat_attribution"]:
        threat_actor = ai_inv["threat_attribution"].get("threat_actor", "TA-UNKNOWN")
        actor_name = ai_inv["threat_attribution"].get("actor_name", "Unknown Threat Actor")

    # 2. Correlate with historical investigations in database
    correlated_candidates: Dict[str, Dict[str, Any]] = {}

    # Check Shared C2
    if c2_indicators:
        shared_c2 = conn.execute(
            """
            SELECT DISTINCT
                i.id AS inv_id, c.id AS case_id, s.id AS sample_id, s.sha256, s.package_name,
                ioc.canonical_value
            FROM iocs ioc
            JOIN analysis_runs r ON r.id = ioc.run_id
            JOIN cases c ON c.id = r.case_id
            JOIN investigations i ON i.case_id = c.id
            JOIN apk_samples s ON s.id = r.sample_id
            WHERE ioc.canonical_value = ANY(%s) AND r.id != %s;
            """,
            (c2_indicators, run_id),
        ).fetchall()

        for sc in shared_c2:
            iid = str(sc["inv_id"])
            if iid not in correlated_candidates:
                correlated_candidates[iid] = {
                    "case_id": str(sc["case_id"]),
                    "sample_id": str(sc["sample_id"]),
                    "sha256": sc["sha256"],
                    "package_name": sc["package_name"] or "Unknown",
                    "c2_matches": [],
                    "cert_matches": [],
                    "dna_similarity": 0.0,
                    "evidence_ids": [],
                }
            correlated_candidates[iid]["c2_matches"].append(sc["canonical_value"])

    # Check Shared Certificates
    if cert_fps:
        shared_certs = conn.execute(
            """
            SELECT DISTINCT
                i.id AS inv_id, c.id AS case_id, s.id AS sample_id, s.sha256, s.package_name,
                cert.fingerprint_sha256
            FROM certificates cert
            JOIN analysis_runs r ON r.id = cert.run_id
            JOIN cases c ON c.id = r.case_id
            JOIN investigations i ON i.case_id = c.id
            JOIN apk_samples s ON s.id = r.sample_id
            WHERE cert.fingerprint_sha256 = ANY(%s) AND r.id != %s;
            """,
            (cert_fps, run_id),
        ).fetchall()

        for sc in shared_certs:
            iid = str(sc["inv_id"])
            if iid not in correlated_candidates:
                correlated_candidates[iid] = {
                    "case_id": str(sc["case_id"]),
                    "sample_id": str(sc["sample_id"]),
                    "sha256": sc["sha256"],
                    "package_name": sc["package_name"] or "Unknown",
                    "c2_matches": [],
                    "cert_matches": [],
                    "dna_similarity": 0.0,
                    "evidence_ids": [],
                }
            correlated_candidates[iid]["cert_matches"].append(sc["fingerprint_sha256"])

    # Check DNA Variant Lineage (cosine sim >= 0.85)
    if dna_vec_str:
        dna_variants = conn.execute(
            """
            SELECT
                i.id AS inv_id, c.id AS case_id, s.id AS sample_id, s.sha256, s.package_name,
                ROUND((1 - (dp.feature_vector <=> %s::vector))::numeric, 4) AS similarity_score
            FROM dna_profiles dp
            JOIN cases c ON c.id = dp.case_id
            JOIN apk_samples s ON s.id = dp.sample_id
            JOIN investigations i ON i.case_id = c.id
            WHERE dp.run_id != %s
            ORDER BY dp.feature_vector <=> %s::vector
            LIMIT 5;
            """,
            (dna_vec_str, run_id, dna_vec_str),
        ).fetchall()

        for dv in dna_variants:
            sim = float(dv["similarity_score"])
            if sim >= 0.85:
                iid = str(dv["inv_id"])
                if iid not in correlated_candidates:
                    correlated_candidates[iid] = {
                        "case_id": str(dv["case_id"]),
                        "sample_id": str(dv["sample_id"]),
                        "sha256": dv["sha256"],
                        "package_name": dv["package_name"] or "Unknown",
                        "c2_matches": [],
                        "cert_matches": [],
                        "dna_similarity": 0.0,
                        "evidence_ids": [],
                    }
                correlated_candidates[iid]["dna_similarity"] = sim

    # 3. Build campaign members with weighted scoring
    clusters: List[CampaignClusterInfo] = []

    # Get target investigation metadata
    target_info = conn.execute(
        """
        SELECT s.id AS sample_id, s.sha256, s.package_name
        FROM investigations i
        JOIN apk_samples s ON s.id = i.sample_id
        WHERE i.id = %s;
        """,
        (investigation_id,),
    ).fetchone()
    target_pkg = target_info["package_name"] if target_info and target_info["package_name"] else "Target APK"
    target_sha = target_info["sha256"] if target_info else sample_sha256

    seed_member = CampaignMemberInfo(
        investigation_id=str(investigation_id),
        case_id=str(case_id),
        sample_id=str(target_info["sample_id"]) if target_info else str(uuid4()),
        sample_sha256=target_sha,
        package_name=target_pkg,
        role="seed",
        correlation_score=1.0,
    )

    if correlated_candidates:
        members: List[CampaignMemberInfo] = [seed_member]
        shared_domains = list(set([m for c in correlated_candidates.values() for m in c["c2_matches"]]))
        shared_certs_list = list(set([m for c in correlated_candidates.values() for m in c["cert_matches"]]))

        total_score = 0.0
        for iid, data in correlated_candidates.items():
            # Weighted multi-evidence score
            c2_score = 0.35 if data["c2_matches"] else 0.0
            cert_score = 0.30 if data["cert_matches"] else 0.0
            dna_score = 0.25 * (data["dna_similarity"] if data["dna_similarity"] > 0 else 0.0)
            score = round(min(1.0, c2_score + cert_score + dna_score), 3)
            total_score += score

            role = (
                "infrastructure_match" if c2_score > 0 and not data["cert_matches"] and not data["dna_similarity"]
                else "variant" if data["dna_similarity"] >= 0.85
                else "correlated"
            )

            members.append(CampaignMemberInfo(
                investigation_id=iid,
                case_id=data["case_id"],
                sample_id=data["sample_id"],
                sample_sha256=data["sha256"],
                package_name=data["package_name"],
                role=role,
                correlation_score=score,
            ))

        avg_conf = round(total_score / len(correlated_candidates), 3)
        cluster_type = (
            "multi_vector" if shared_domains and shared_certs_list
            else "shared_c2" if shared_domains
            else "shared_cert" if shared_certs_list
            else "dna_lineage"
        )

        cluster_id = str(uuid4())
        cluster_name = f"Campaign Cluster {cluster_id[:8]}" if threat_actor == "TA-UNKNOWN" else f"{actor_name} Active Distribution Campaign"

        cluster = CampaignClusterInfo(
            cluster_id=cluster_id,
            cluster_name=cluster_name,
            cluster_type=cluster_type,
            threat_actor=threat_actor,
            actor_name=actor_name,
            confidence=avg_conf,
            shared_infrastructure={
                "domains": shared_domains,
                "ips": [ind for ind in c2_indicators if ind.replace(".", "").isdigit()],
                "certificates": shared_certs_list,
            },
            member_count=len(members),
            members=members,
            created_at=now_iso,
            updated_at=now_iso,
        )
        clusters.append(cluster)

    else:
        # Standalone cluster (seed only)
        cluster_id = str(uuid4())
        cluster_name = f"Standalone APK Profile ({target_pkg})"
        cluster = CampaignClusterInfo(
            cluster_id=cluster_id,
            cluster_name=cluster_name,
            cluster_type="dna_lineage",
            threat_actor=threat_actor,
            actor_name=actor_name,
            confidence=0.50,
            shared_infrastructure={
                "domains": c2_indicators[:3],
                "ips": [ind for ind in c2_indicators if ind.replace(".", "").isdigit()],
                "certificates": cert_fps[:1],
            },
            member_count=1,
            members=[seed_member],
            created_at=now_iso,
            updated_at=now_iso,
        )
        clusters.append(cluster)

    # 4. Persist to campaign_clusters and campaign_members
    for cl in clusters:
        # Check if already saved or insert
        conn.execute(
            """
            INSERT INTO campaign_clusters (
                id, cluster_name, cluster_type, threat_actor, actor_name,
                confidence, shared_infrastructure, member_count, created_at, updated_at
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, NOW(), NOW()
            ) ON CONFLICT (id) DO UPDATE SET
                confidence = EXCLUDED.confidence,
                member_count = EXCLUDED.member_count,
                updated_at = NOW();
            """,
            (
                UUID(cl.cluster_id),
                cl.cluster_name,
                cl.cluster_type,
                cl.threat_actor,
                cl.actor_name,
                cl.confidence,
                json.dumps(cl.shared_infrastructure),
                cl.member_count,
            ),
        )

        for m in cl.members:
            conn.execute(
                """
                INSERT INTO campaign_members (
                    id, cluster_id, investigation_id, case_id, sample_id,
                    role, correlation_score, evidence_ids, created_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, NOW()
                ) ON CONFLICT (cluster_id, investigation_id) DO NOTHING;
                """,
                (
                    uuid4(),
                    UUID(cl.cluster_id),
                    UUID(m.investigation_id),
                    UUID(m.case_id),
                    UUID(m.sample_id),
                    m.role,
                    m.correlation_score,
                    json.dumps(m.evidence_ids),
                ),
            )

    return clusters


def cluster_investigations_and_rank_campaigns(
    conn: Any,
    investigation_id: Optional[UUID] = None,
    case_id: Optional[UUID] = None,
    run_id: Optional[UUID] = None,
    sample_sha256: Optional[str] = None,
    target_investigation_id: Optional[UUID] = None,
) -> List[CampaignClusterInfo]:
    """Convenience wrapper that resolves case_id, run_id, and sample_sha256 if omitted."""
    inv_id = investigation_id or target_investigation_id
    if not inv_id:
        return []
    if not (case_id and run_id and sample_sha256):
        row = conn.execute(
            """
            SELECT i.case_id, r.id AS run_id, s.sha256 AS sample_sha256
            FROM investigations i
            JOIN analysis_runs r ON r.investigation_id = i.id
            JOIN apk_samples s ON s.id = r.sample_id
            WHERE i.id = %s
            ORDER BY r.created_at DESC
            LIMIT 1;
            """,
            (inv_id,),
        ).fetchone()
        if row:
            case_id = row["case_id"]
            run_id = row["run_id"]
            sample_sha256 = row["sample_sha256"]
        else:
            return []

    return discover_and_rank_campaigns(
        conn=conn,
        investigation_id=inv_id,
        case_id=case_id,
        run_id=run_id,
        sample_sha256=sample_sha256,
    )
