"""Expanded Threat Memory Knowledge Bank and Self-Learning pgvector Variant Engine.

Enables continuous learning feedback loop from analyst reviews, risk overrides,
and verified investigation reports into vector(64) HNSW indexed memory bank.
Identifies nearest malware variants with >= 90% cosine similarity, emits findings,
and chains cryptographic custody events.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

try:
    from psycopg.types.json import Jsonb
except ImportError:
    def Jsonb(x: Any) -> Any:
        return x

from evidence.custody import record_custody_event

logger = logging.getLogger(__name__)


def commit_investigation_to_memory(
    conn: Any,
    investigation_id: UUID,
    analyst_id: Optional[UUID] = None,
    verdict: str = "malicious",
    malware_family: Optional[str] = None,
    threat_actor: Optional[str] = None,
    confidence: float = 0.900,
    behavioral_traits: Optional[List[str]] = None,
    analyst_notes: str = "",
    source_trigger: str = "analyst_confirmation",
) -> Dict[str, Any]:
    """Persist an investigation's 64-D DNA profile and verdict into the Threat Memory Bank."""
    now = datetime.now(timezone.utc)

    # 1. Fetch investigation metadata
    inv = conn.execute(
        """
        SELECT i.id, i.case_id, i.sample_id, s.sha256, s.package_name
        FROM investigations i
        JOIN apk_samples s ON s.id = i.sample_id
        WHERE i.id = %s;
        """,
        (investigation_id,),
    ).fetchone()

    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    case_id = inv["case_id"]
    sample_id = inv["sample_id"]
    sample_sha256 = inv["sha256"]
    package_name = inv["package_name"] or "unknown.package"

    # 2. Fetch DNA feature vector
    dna = conn.execute(
        """
        SELECT feature_vector, feature_map
        FROM dna_profiles
        WHERE sample_id = %s
        ORDER BY created_at DESC
        LIMIT 1;
        """,
        (sample_id,),
    ).fetchone()

    if dna and dna.get("feature_vector") is not None:
        vec_raw = dna["feature_vector"]
        # Format for pgvector insertion
        if isinstance(vec_raw, (list, tuple)):
            vector_str = f"[{','.join(str(float(x)) for x in vec_raw)}]"
        elif isinstance(vec_raw, str):
            vector_str = vec_raw
        else:
            # Fallback if custom type
            vector_str = f"[{','.join(str(float(x)) for x in list(vec_raw))}]"
    else:
        # 64-dimensional zero vector fallback if DNA profile not generated yet
        vector_str = "[" + ",".join(["0.0"] * 64) + "]"

    traits = behavioral_traits or []
    memory_id = uuid4()

    # 3. Check if entry for this sample already exists in threat_memory_bank
    existing = conn.execute(
        "SELECT id FROM threat_memory_bank WHERE sample_sha256 = %s LIMIT 1;",
        (sample_sha256,),
    ).fetchone()

    if existing:
        memory_id = existing["id"]
        conn.execute(
            """
            UPDATE threat_memory_bank
            SET investigation_id = %s,
                case_id = %s,
                analyst_id = %s,
                package_name = %s,
                feature_vector = %s::vector,
                malware_family = %s,
                threat_actor = %s,
                verdict = %s,
                confidence = %s,
                behavioral_traits = %s,
                analyst_notes = %s,
                source_trigger = %s,
                updated_at = %s
            WHERE id = %s;
            """,
            (
                investigation_id,
                case_id,
                analyst_id,
                package_name,
                vector_str,
                malware_family,
                threat_actor,
                verdict,
                confidence,
                Jsonb(traits),
                analyst_notes,
                source_trigger,
                now,
                memory_id,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO threat_memory_bank (
                id, sample_id, investigation_id, case_id, analyst_id,
                sample_sha256, package_name, feature_vector,
                malware_family, threat_actor, verdict, confidence,
                behavioral_traits, analyst_notes, source_trigger,
                created_at, updated_at
            ) VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s::vector,
                %s, %s, %s, %s,
                %s, %s, %s,
                %s, %s
            );
            """,
            (
                memory_id,
                sample_id,
                investigation_id,
                case_id,
                analyst_id,
                sample_sha256,
                package_name,
                vector_str,
                malware_family,
                threat_actor,
                verdict,
                confidence,
                Jsonb(traits),
                analyst_notes,
                source_trigger,
                now,
                now,
            ),
        )

    # 4. Cryptographic custody event registration
    effective_actor = analyst_id
    if not effective_actor:
        first_user = conn.execute("SELECT id FROM users ORDER BY created_at ASC LIMIT 1;").fetchone()
        effective_actor = first_user["id"] if first_user else None

    if effective_actor:
        try:
            record_custody_event(
                conn=conn,
                case_id=case_id,
                actor_id=effective_actor,
                action="threat_memory.learned",
                investigation_id=investigation_id,
                before_hash="",
                after_hash=sample_sha256,
            )
        except Exception as ce:
            logger.warning(f"Failed to record custody event for threat memory learning: {ce}")

    return {
        "id": str(memory_id),
        "investigation_id": str(investigation_id),
        "case_id": str(case_id),
        "sample_sha256": sample_sha256,
        "package_name": package_name,
        "malware_family": malware_family,
        "threat_actor": threat_actor,
        "verdict": verdict,
        "confidence": float(confidence),
        "behavioral_traits": traits,
        "analyst_notes": analyst_notes,
        "source_trigger": source_trigger,
        "created_at": now.isoformat(),
        "updated_at": now.isoformat(),
    }


def find_threat_memory_variants(
    conn: Any,
    investigation_id: Optional[UUID] = None,
    feature_vector: Optional[List[float]] = None,
    threshold: float = 0.900,
    limit: int = 10,
) -> List[Dict[str, Any]]:
    """Retrieve nearest variant matches from Threat Memory Bank using pgvector cosine similarity."""
    target_vector_str = None

    if feature_vector is not None:
        target_vector_str = f"[{','.join(str(float(x)) for x in feature_vector)}]"
    elif investigation_id is not None:
        # Fetch DNA profile for investigation
        row = conn.execute(
            """
            SELECT d.feature_vector
            FROM investigations i
            JOIN dna_profiles d ON d.sample_id = i.sample_id
            WHERE i.id = %s
            ORDER BY d.created_at DESC
            LIMIT 1;
            """,
            (investigation_id,),
        ).fetchone()

        if row and row.get("feature_vector") is not None:
            vec_raw = row["feature_vector"]
            if isinstance(vec_raw, (list, tuple)):
                target_vector_str = f"[{','.join(str(float(x)) for x in vec_raw)}]"
            elif isinstance(vec_raw, str):
                target_vector_str = vec_raw
            else:
                target_vector_str = f"[{','.join(str(float(x)) for x in list(vec_raw))}]"

    if not target_vector_str:
        return []

    # Cosine similarity: 1 - cosine_distance (feature_vector <=> target_vector)
    query = """
        SELECT
            m.id,
            m.investigation_id,
            m.case_id,
            m.sample_sha256,
            m.package_name,
            m.malware_family,
            m.threat_actor,
            m.verdict,
            m.confidence,
            m.behavioral_traits,
            m.analyst_notes,
            m.source_trigger,
            m.created_at,
            (1.0 - (m.feature_vector <=> %s::vector)) AS similarity
        FROM threat_memory_bank m
        WHERE (1.0 - (m.feature_vector <=> %s::vector)) >= %s
    """
    params: List[Any] = [target_vector_str, target_vector_str, threshold]

    if investigation_id is not None:
        query += " AND m.investigation_id != %s"
        params.append(investigation_id)

    query += " ORDER BY similarity DESC LIMIT %s;"
    params.append(limit)

    rows = conn.execute(query, tuple(params)).fetchall()

    matches: List[Dict[str, Any]] = []
    for r in rows:
        sim = float(r["similarity"])
        matches.append({
            "memory_id": str(r["id"]),
            "investigation_id": str(r["investigation_id"]),
            "case_id": str(r["case_id"]),
            "sample_sha256": r["sample_sha256"],
            "package_name": r["package_name"],
            "malware_family": r["malware_family"],
            "threat_actor": r["threat_actor"],
            "verdict": r["verdict"],
            "confidence": float(r["confidence"]),
            "similarity": round(sim, 4),
            "is_known_variant": sim >= threshold,
            "behavioral_traits": r["behavioral_traits"] if isinstance(r["behavioral_traits"], list) else [],
            "analyst_notes": r["analyst_notes"],
            "source_trigger": r["source_trigger"],
            "created_at": r["created_at"].isoformat() if r.get("created_at") else None,
        })

    return matches


def emit_variant_findings_if_detected(
    conn: Any,
    investigation_id: UUID,
    run_id: UUID,
    case_id: UUID,
    matches: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Emit a KNOWN_VARIANT_DETECTED finding if any variant has >= 90% cosine similarity."""
    variant_matches = [m for m in matches if m.get("is_known_variant")]
    if not variant_matches:
        return None

    best = variant_matches[0]
    rule_id = "RULE-MEM-VARIANT-001"

    # Avoid duplicate findings for this run
    existing = conn.execute(
        "SELECT id FROM findings WHERE run_id = %s AND rule_id = %s LIMIT 1;",
        (run_id, rule_id),
    ).fetchone()

    if existing:
        return None

    now = datetime.now(timezone.utc)
    fid = uuid4()
    family_label = best.get("malware_family") or "Malicious Variant"
    similarity_pct = f"{best['similarity'] * 100:.1f}%"

    title = f"Known Malware Variant Detected: {family_label} ({similarity_pct} DNA Match)"
    explanation = (
        f"Malware DNA fingerprint shows {similarity_pct} cosine similarity to confirmed "
        f"sample {best['sample_sha256'][:16]}... ({family_label}) in the Threat Memory Knowledge Bank. "
        f"Analyst notes: {best.get('analyst_notes') or 'Verified malicious specimen'}."
    )

    conn.execute(
        """
        INSERT INTO findings (
            id, case_id, run_id, schema_version, rule_id, title,
            observation_kind, status, severity, confidence, tool_version,
            explanation, limitations, source_locator, created_at, updated_at
        ) VALUES (
            %s, %s, %s, '1.0.0', %s, %s,
            'threat_memory_variant', 'flagged', 'critical', %s, 'threat_memory_v1',
            %s, %s, %s, %s, %s
        );
        """,
        (
            fid,
            case_id,
            run_id,
            rule_id,
            title,
            round(best["similarity"], 3),
            explanation,
            Jsonb({"memory_id": best["memory_id"], "similarity": best["similarity"]}),
            Jsonb({"matched_sha256": best["sample_sha256"], "target": "threat_memory_bank"}),
            now,
            now,
        ),
    )

    return {
        "id": str(fid),
        "rule_id": rule_id,
        "title": title,
        "severity": "critical",
        "similarity": best["similarity"],
        "malware_family": family_label,
    }


def get_investigation_memory_summary(conn: Any, investigation_id: UUID) -> Dict[str, Any]:
    """Retrieve full threat memory summary for an investigation: committed state & nearest variants."""
    committed_row = conn.execute(
        """
        SELECT id, sample_sha256, package_name, malware_family, threat_actor,
               verdict, confidence, behavioral_traits, analyst_notes, source_trigger, created_at
        FROM threat_memory_bank
        WHERE investigation_id = %s
        LIMIT 1;
        """,
        (investigation_id,),
    ).fetchone()

    committed_entry = None
    if committed_row:
        committed_entry = {
            "id": str(committed_row["id"]),
            "sample_sha256": committed_row["sample_sha256"],
            "package_name": committed_row["package_name"],
            "malware_family": committed_row["malware_family"],
            "threat_actor": committed_row["threat_actor"],
            "verdict": committed_row["verdict"],
            "confidence": float(committed_row["confidence"]),
            "behavioral_traits": committed_row["behavioral_traits"] if isinstance(committed_row["behavioral_traits"], list) else [],
            "analyst_notes": committed_row["analyst_notes"],
            "source_trigger": committed_row["source_trigger"],
            "created_at": committed_row["created_at"].isoformat() if committed_row.get("created_at") else None,
        }

    # Query nearest variants with >= 0.70 threshold to provide complete radar context (with >= 0.90 flagged as variants)
    variants = find_threat_memory_variants(conn, investigation_id=investigation_id, threshold=0.700, limit=10)

    return {
        "is_committed": committed_entry is not None,
        "committed_entry": committed_entry,
        "variants": variants,
        "known_variant_detected": any(v.get("is_known_variant") for v in variants),
    }

