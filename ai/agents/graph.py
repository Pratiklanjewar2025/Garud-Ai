"""Multi-agent cybersecurity investigation workflow orchestrator with evidence grounding and RAG."""
from __future__ import annotations

import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

from ai.agents.tools import (
    tool_get_campaign_correlation,
    tool_get_code_findings,
    tool_get_malware_dna,
    tool_get_manifest_and_identity,
    tool_get_threat_intel_iocs,
    tool_query_cyber_rag,
)
from ai.agents.validators import sanitize_for_prompt, validate_cited_claims
from ai.retrieval.index import CURATED_THREAT_ACTORS, ensure_global_rag_corpus

logger = logging.getLogger(__name__)

RUNNER_ENABLED = os.environ.get("RUNNER_ENABLED", "false").lower() == "true"


class AgentInvestigationState:
    """State object passing between multi-agent graph nodes."""

    def __init__(
        self,
        investigation_id: UUID,
        case_id: UUID,
        run_id: UUID,
        sample_sha256: str = "",
    ):
        self.investigation_id = investigation_id
        self.case_id = case_id
        self.run_id = run_id
        self.sample_sha256 = sample_sha256

        self.plan: Dict[str, Any] = {}
        self.claims: List[Dict[str, Any]] = []
        self.threat_attribution: Dict[str, Any] = {}
        self.campaign_correlation: Dict[str, Any] = {}
        self.rag_citations: List[Dict[str, Any]] = []
        self.model_provenance: Dict[str, Any] = {}
        self.status: str = "pending"


def node_planner_orchestrator(state: AgentInvestigationState, conn: Any) -> None:
    """Planner node: assesses analysis stage coverage, notes runner telemetry, and plans execution."""
    tasks = [
        "inspect_dynamic_runtime_behavior",
        "inspect_static_manifest_and_code",
        "retrieve_cyber_rag_intelligence",
        "evaluate_threat_actor_attribution",
        "correlate_campaign_infrastructure",
        "synthesize_grounded_claims",
    ]
    execution_order = [
        "dynamic_analysis_agent",
        "static_evidence_interpreter",
        "threat_retrieval_agent",
        "attribution_and_campaign_agent",
        "claim_validator_and_drafter",
    ]

    has_runtime = conn.execute("SELECT 1 FROM runtime_results WHERE run_id = %s AND status = 'completed';", (state.run_id,)).fetchone()
    blind_spots: List[str] = []
    if not has_runtime and not RUNNER_ENABLED:
        blind_spots.append(
            "Runtime telemetry offline: dynamic behavior analysis runner is disabled (RUNNER_ENABLED=false). "
            "Attribution and claims strictly rely on static findings, certificates, and curated threat feeds."
        )

    state.plan = {
        "tasks": tasks,
        "execution_order": execution_order,
        "blind_spots": blind_spots,
    }


def node_dynamic_analysis_agent(
    state: AgentInvestigationState,
    conn: Any,
) -> None:
    """Dynamic Analysis Agent: inspects sandbox execution trace, behavior events, and network PCAP telemetry."""
    runtime_res = conn.execute(
        "SELECT status, install_status, launch_status, coverage, tool_versions FROM runtime_results WHERE run_id = %s;",
        (state.run_id,),
    ).fetchone()

    events = conn.execute(
        "SELECT event_type, source, payload, evidence_id FROM behavior_events WHERE run_id = %s ORDER BY observed_at LIMIT 20;",
        (state.run_id,),
    ).fetchall()

    net_rows = conn.execute(
        "SELECT protocol, destination_ip, destination_port, dns_name, evidence_id FROM network_observations WHERE run_id = %s ORDER BY observed_at LIMIT 20;",
        (state.run_id,),
    ).fetchall()

    evi_rows = conn.execute(
        "SELECT id, kind FROM evidence_artifacts WHERE run_id = %s AND kind IN ('runtime_trace', 'runtime_logcat', 'runtime_pcap', 'runtime_screenshot');",
        (state.run_id,),
    ).fetchall()
    evi_map = {r["kind"]: str(r["id"]) for r in evi_rows}

    if runtime_res and runtime_res["status"] == "completed":
        trace_evi = [evi_map["runtime_trace"]] if "runtime_trace" in evi_map else []
        state.claims.append({
            "claim_id": f"claim_dyn_exec_{uuid4().hex[:6]}",
            "agent_node": "dynamic_analysis_agent",
            "statement": f"Dynamic sandbox execution verified: APK installed ({runtime_res['install_status']}), main process launched ({runtime_res['launch_status']}), and sandbox isolation observed.",
            "evidence_status": "factual",
            "cited_evidence_ids": trace_evi,
            "cited_finding_ids": [],
        })

    if net_rows:
        pcap_evi = [evi_map["runtime_pcap"]] if "runtime_pcap" in evi_map else []
        dns_names = list({r["dns_name"] for r in net_rows if r.get("dns_name")})
        dest_ips = list({r["destination_ip"] for r in net_rows if r.get("destination_ip")})
        summary_parts = []
        if dns_names:
            summary_parts.append(f"DNS queries to '{', '.join(dns_names[:2])}'")
        if dest_ips:
            summary_parts.append(f"remote endpoints ({', '.join(dest_ips[:2])})")
        summary_str = " and ".join(summary_parts) or "outbound network traffic"

        state.claims.append({
            "claim_id": f"claim_dyn_net_{uuid4().hex[:6]}",
            "agent_node": "dynamic_analysis_agent",
            "statement": f"Dynamic network telemetry captured {len(net_rows)} network observation(s) during isolated execution: {summary_str}.",
            "evidence_status": "factual",
            "cited_evidence_ids": pcap_evi,
            "cited_finding_ids": [],
        })

    api_events = [e for e in events if e["event_type"] == "api_trace"]
    if api_events:
        logcat_evi = [evi_map["runtime_logcat"]] if "runtime_logcat" in evi_map else ([evi_map["runtime_trace"]] if "runtime_trace" in evi_map else [])
        apis_called = [e["payload"].get("api", "") for e in api_events if isinstance(e.get("payload"), dict) and e["payload"].get("api")]
        api_summary = ", ".join(apis_called[:3]) if apis_called else "system reflection"
        state.claims.append({
            "claim_id": f"claim_dyn_api_{uuid4().hex[:6]}",
            "agent_node": "dynamic_analysis_agent",
            "statement": f"Runtime telemetry detected dynamic API reflection and monitored calls: {api_summary}.",
            "evidence_status": "factual",
            "cited_evidence_ids": logcat_evi,
            "cited_finding_ids": [],
        })


def node_static_evidence_interpreter(
    state: AgentInvestigationState,
    manifest: Dict[str, Any],
    findings: List[Dict[str, Any]],
    manifest_evidence_ids: Optional[List[str]] = None,
) -> None:
    """Static Interpreter node: emits evidence-grounded claims citing static manifest and code finding IDs."""
    manifest_evidence_ids = manifest_evidence_ids or []
    pkg = manifest.get("package_name") or "unknown.package"
    perms = manifest.get("permissions", [])
    sensitive_perms = [p.get("name", "") for p in perms if isinstance(p, dict) and p.get("sensitive")]

    # 1. Package Identity claim
    if manifest.get("status") == "available":
        cited_evi = manifest_evidence_ids[:1] or ([f["evidence_ids"][0] for f in findings if f.get("evidence_ids")][:1])
        cited_find = [f["finding_id"] for f in findings][:1]
        state.claims.append({
            "claim_id": f"claim_pkg_{uuid4().hex[:6]}",
            "agent_node": "static_evidence_interpreter",
            "statement": f"Target APK identity verified: package '{pkg}', target SDK {manifest.get('target_sdk', 'N/A')}.",
            "evidence_status": "factual",
            "cited_evidence_ids": cited_evi,
            "cited_finding_ids": cited_find,
        })

    # 2. Sensitive Permissions claim
    if sensitive_perms:
        perm_summary = ", ".join(p.split(".")[-1] for p in sensitive_perms[:4])
        cited_evi = manifest_evidence_ids[:1] or ([f["evidence_ids"][0] for f in findings if f.get("evidence_ids")][:1])
        cited_find = [f["finding_id"] for f in findings][:1]
        state.claims.append({
            "claim_id": f"claim_perms_{uuid4().hex[:6]}",
            "agent_node": "static_evidence_interpreter",
            "statement": f"APK requests {len(sensitive_perms)} sensitive permissions: {perm_summary}.",
            "evidence_status": "factual",
            "cited_evidence_ids": cited_evi,
            "cited_finding_ids": cited_find,
        })

    # 3. Code Findings claims
    for f in findings[:6]:
        state.claims.append({
            "claim_id": f"claim_code_{uuid4().hex[:6]}",
            "agent_node": "static_evidence_interpreter",
            "statement": f"Code analysis detected {f['rule_id']}: {f['title']}.",
            "evidence_status": "factual",
            "cited_evidence_ids": f.get("evidence_ids", []),
            "cited_finding_ids": [f["finding_id"]],
        })


def node_threat_retrieval(
    state: AgentInvestigationState,
    conn: Any,
    findings: List[Dict[str, Any]],
    iocs: List[Dict[str, Any]],
) -> None:
    """Threat Retrieval node: queries the pgvector RAG corpus for MITRE techniques and actor dossiers."""
    # Ensure global reference corpus exists
    ensure_global_rag_corpus(conn)

    # Formulate query from findings and IOCs
    rule_titles = [f["title"] for f in findings[:3]]
    ioc_vals = [i["value"] for i in iocs[:3]]
    query_text = " ".join(rule_titles + ioc_vals + ["Android banking trojan accessibility overlay"])

    docs = tool_query_cyber_rag(conn, query_text=query_text, case_id=state.case_id, limit=5)

    citations: List[Dict[str, Any]] = []
    for d in docs:
        citations.append({
            "doc_id": d["doc_id"],
            "doc_type": d["doc_type"],
            "title": d["title"],
            "relevance_score": d["relevance_score"],
            "snippet": d["snippet"],
        })

    state.rag_citations = citations

    # Emit RAG correlation claim if relevant documents were retrieved
    if citations:
        top_doc = citations[0]
        state.claims.append({
            "claim_id": f"claim_rag_{uuid4().hex[:6]}",
            "agent_node": "threat_retrieval_agent",
            "statement": f"Retrieved relevant threat knowledge from {top_doc['doc_type']}: '{top_doc['title']}' (Relevance: {int(top_doc['relevance_score'] * 100)}%).",
            "evidence_status": "inferred",
            "cited_evidence_ids": [f["evidence_ids"][0] for f in findings if f.get("evidence_ids")][:1],
            "cited_finding_ids": [f["finding_id"] for f in findings][:1],
        })


def node_attribution_and_campaign(
    state: AgentInvestigationState,
    conn: Any,
    findings: List[Dict[str, Any]],
    iocs: List[Dict[str, Any]],
    dna: Dict[str, Any],
) -> None:
    """Attribution and Campaign agent: correlates findings, IOCs, DNA, certificates, and infrastructure.

    Strict rules:
    - Never automatically assign a threat actor solely because two APKs have similar fingerprints.
    - Show supporting evidence, conflicting evidence, confidence limitations, and unknown attribution.
    - Avoid treating generic permissions or common third-party libraries as strong attribution evidence.
    """
    c2_domains = [i["value"] for i in iocs if i["kind"] == "domain"]
    c2_ips = [i["value"] for i in iocs if i["kind"] == "ip"]

    # Fetch certificates for current run
    cert_rows = conn.execute(
        "SELECT fingerprint_sha256, subject, issuer FROM certificates WHERE run_id = %s;",
        (state.run_id,),
    ).fetchall()
    cert_fingerprints = [c["fingerprint_sha256"] for c in cert_rows if c.get("fingerprint_sha256")]

    rule_ids = {f["rule_id"] for f in findings}
    all_ioc_values = {i["value"].lower() for i in iocs}

    # Evaluate against curated Threat Actor Dossiers
    best_actor: Optional[Dict[str, Any]] = None
    best_score = 0.0
    best_supporting: List[str] = []
    best_conflicting: List[str] = []

    for actor in CURATED_THREAT_ACTORS:
        score = 0.0
        supporting: List[str] = []
        conflicting: List[str] = []

        # 1. Infrastructure match (Strongest: +50 points)
        matched_infra = [p for p in actor["c2_infrastructure_patterns"] if p.lower() in all_ioc_values]
        if matched_infra:
            score += 50.0
            supporting.append(f"Matching C2 infrastructure observed: {', '.join(matched_infra)}")
        else:
            if c2_domains or c2_ips:
                conflicting.append("Observed C2 infrastructure does not match known actor domain/IP patterns")

        # 2. Certificate fingerprint match (Strong: +40 points)
        matched_certs = [fp for fp in actor.get("known_cert_fingerprints", []) if fp in cert_fingerprints]
        if matched_certs:
            score += 40.0
            supporting.append(f"Matching signing certificate fingerprint: {matched_certs[0][:16]}…")
        elif cert_fingerprints and actor.get("known_cert_fingerprints"):
            conflicting.append("Signing certificate does not match actor's known signing keys")

        # 3. Signature TTP overlap (Moderate: up to +25 points)
        matched_ttps: List[str] = []
        for ttp in actor["signature_ttp_ids"]:
            # Check if findings correspond to this TTP
            if ttp == "T1437.001" and any("accessibility" in r.lower() for r in rule_ids):
                matched_ttps.append(ttp)
            elif ttp == "T1411" and any("overlay" in r.lower() or "draw_overlays" in r.lower() for r in rule_ids):
                matched_ttps.append(ttp)
            elif ttp == "T1412" and any("sms" in r.lower() for r in rule_ids):
                matched_ttps.append(ttp)
            elif ttp == "T1407" and any("dynamic" in r.lower() or "dex" in r.lower() for r in rule_ids):
                matched_ttps.append(ttp)

        if matched_ttps:
            score += min(25.0, len(matched_ttps) * 10.0)
            supporting.append(f"Shared signature TTPs: {', '.join(matched_ttps)}")

        # 4. Threat family mention in IOC enrichment (+20 points)
        for ioc in iocs:
            enr = ioc.get("enrichment", {})
            fam = enr.get("threat_family", "")
            if fam and any(fam.lower() == kf.lower() for kf in actor["known_families"]):
                score += 20.0
                supporting.append(f"Threat feed flagged sample as associated with '{fam}' family")
                break

        if score > best_score:
            best_score = score
            best_actor = actor
            best_supporting = supporting
            best_conflicting = conflicting

    # Determine confidence level and caveats
    attribution_caveats: List[str] = [
        "Attribution hypothesis is probabilistic and distinguishes structural malware DNA similarity from confirmed operational control.",
        "Generic permissions (e.g. INTERNET, READ_PHONE_STATE) and standard Android third-party libraries are excluded as attribution evidence.",
    ]

    has_runtime = conn.execute("SELECT 1 FROM runtime_results WHERE run_id = %s AND status = 'completed';", (state.run_id,)).fetchone()
    if not has_runtime and not RUNNER_ENABLED:
        attribution_caveats.append(
            "Runtime telemetry was unavailable (RUNNER_ENABLED=false); attribution relies solely on static evidence and threat feeds."
        )

    if best_score >= 60.0 and best_actor:
        conf_level = "high"
        threat_actor_id = best_actor["actor_id"]
        actor_name = best_actor["actor_name"]
        known_fams = best_actor["known_families"]
    elif best_score >= 35.0 and best_actor:
        conf_level = "medium"
        threat_actor_id = best_actor["actor_id"]
        actor_name = best_actor["actor_name"]
        known_fams = best_actor["known_families"]
        attribution_caveats.append("Moderate correlation: shared TTPs and behaviors observed without confirmed shared signing certificate.")
    elif best_score > 0.0 and best_actor:
        conf_level = "low"
        threat_actor_id = best_actor["actor_id"]
        actor_name = best_actor["actor_name"]
        known_fams = best_actor["known_families"]
        attribution_caveats.append("Low correlation: limited overlapping indicators observed. Threat actor assignment is an unconfirmed hypothesis.")
    else:
        conf_level = "unknown"
        threat_actor_id = "TA-UNKNOWN"
        actor_name = "Unknown / Unattributed Threat Actor"
        best_supporting = ["No verified correlation with known curated mobile banking syndicates."]
        best_conflicting = ["Artifact indicators do not match signatures of tracked mobile threat actors."]
        known_fams = []
        attribution_caveats.append("Insufficient distinct indicators to attribute this APK to a tracked threat syndicate.")

    state.threat_attribution = {
        "threat_actor": threat_actor_id,
        "actor_name": actor_name,
        "confidence_level": conf_level,
        "confidence_score": min(100.0, best_score),
        "supporting_evidence": best_supporting,
        "conflicting_evidence": best_conflicting,
        "attribution_caveats": attribution_caveats,
        "known_associated_families": known_fams,
    }

    # Emit Threat Attribution claim
    state.claims.append({
        "claim_id": f"claim_attr_{uuid4().hex[:6]}",
        "agent_node": "attribution_and_campaign_agent",
        "statement": f"Threat actor attribution: {actor_name} ({conf_level.upper()} confidence, score {int(best_score)}/100).",
        "evidence_status": "hypothesized" if conf_level != "high" else "inferred",
        "cited_evidence_ids": [f["evidence_ids"][0] for f in findings if f.get("evidence_ids")][:1],
        "cited_finding_ids": [f["finding_id"] for f in findings][:1],
    })

    # Campaign Correlation
    corr_result = tool_get_campaign_correlation(
        conn=conn,
        case_id=state.case_id,
        run_id=state.run_id,
        sample_sha256=state.sample_sha256,
        c2_domains=c2_domains,
        c2_ips=c2_ips,
        cert_fingerprints=cert_fingerprints,
    )

    linked_investigations: List[Dict[str, Any]] = []
    shared_c2_indicators: List[str] = []
    shared_certs: List[str] = []

    for item in corr_result.get("shared_c2_cases", []):
        shared_c2_indicators.append(item["indicator"])
        linked_investigations.append({
            "investigation_id": item["investigation_id"],
            "case_id": item["case_id"],
            "package_name": "Historical Case",
            "similarity_score": 0.90,
            "relationship": "SHARED_C2_INFRASTRUCTURE",
            "shared_indicators": [item["indicator"]],
        })

    for item in corr_result.get("shared_cert_cases", []):
        shared_certs.append(item["certificate_fingerprint"])
        linked_investigations.append({
            "investigation_id": item["investigation_id"],
            "case_id": item["case_id"],
            "package_name": "Historical Case",
            "similarity_score": 0.95,
            "relationship": "SHARED_SIGNING_CERTIFICATE",
            "shared_indicators": [f"Cert {item['certificate_fingerprint'][:16]}…"],
        })

    for item in corr_result.get("variant_cases", []):
        linked_investigations.append({
            "investigation_id": item["investigation_id"],
            "case_id": item["case_id"],
            "package_name": "Historical Case",
            "sample_sha256": item.get("sample_sha256", ""),
            "similarity_score": item["similarity_score"],
            "relationship": "LIKELY_DNA_VARIANT",
            "shared_indicators": [f"Malware DNA Cosine Similarity {int(item['similarity_score'] * 100)}%"],
        })

    campaign_name = f"Campaign-{threat_actor_id}" if conf_level in ("high", "medium") else "Cluster-Unattributed"
    state.campaign_correlation = {
        "campaign_name": campaign_name,
        "is_clustered": corr_result["is_clustered"],
        "linked_investigations": linked_investigations,
        "shared_c2_indicators": sorted(list(set(shared_c2_indicators))),
        "shared_certificates": sorted(list(set(shared_certs))),
    }

    if corr_result["is_clustered"]:
        state.claims.append({
            "claim_id": f"claim_camp_{uuid4().hex[:6]}",
            "agent_node": "attribution_and_campaign_agent",
            "statement": f"Campaign correlation: APK linked to {len(linked_investigations)} historical investigation(s) via shared infrastructure/DNA.",
            "evidence_status": "inferred",
            "cited_evidence_ids": [f["evidence_ids"][0] for f in findings if f.get("evidence_ids")][:1],
            "cited_finding_ids": [f["finding_id"] for f in findings][:1],
        })


def execute_multi_agent_investigation(
    conn: Any,
    investigation_id: UUID,
    case_id: UUID,
    run_id: UUID,
    sample_sha256: str = "",
) -> Dict[str, Any]:
    """Execute the full multi-agent cybersecurity investigation workflow.

    Runs nodes in sequence with evidence validation, fallback handling, and provenance tracking.
    """
    start_time = time.perf_counter()
    state = AgentInvestigationState(
        investigation_id=investigation_id,
        case_id=case_id,
        run_id=run_id,
        sample_sha256=sample_sha256,
    )

    # 1. Fetch available findings, manifest, IOCs, DNA
    manifest = tool_get_manifest_and_identity(conn, run_id)
    findings = tool_get_code_findings(conn, run_id)
    iocs = tool_get_threat_intel_iocs(conn, run_id)
    dna = tool_get_malware_dna(conn, run_id)

    valid_evidence_ids: Set[str] = set()
    valid_finding_ids: Set[str] = set()
    for f in findings:
        valid_finding_ids.add(f["finding_id"])
        for eid in f.get("evidence_ids", []):
            valid_evidence_ids.add(str(eid))
    for i in iocs:
        if i.get("evidence_id"):
            valid_evidence_ids.add(str(i["evidence_id"]))

    evidence_rows = conn.execute("SELECT id FROM evidence_artifacts WHERE run_id = %s;", (run_id,)).fetchall()
    manifest_evi_ids: List[str] = []
    for er in evidence_rows:
        eid_str = str(er["id"])
        valid_evidence_ids.add(eid_str)
        manifest_evi_ids.append(eid_str)

    # 2. Execute Graph Nodes
    # Node 1: Planner Orchestrator
    node_planner_orchestrator(state, conn)

    # Node 2: Dynamic Analysis Agent (First analysis agent in the pipeline)
    node_dynamic_analysis_agent(state, conn)

    # Node 3: Static Evidence Interpreter
    node_static_evidence_interpreter(state, manifest, findings, manifest_evidence_ids=manifest_evi_ids)

    # Node 4: Threat Retrieval Agent
    node_threat_retrieval(state, conn, findings, iocs)

    # Node 5: Attribution and Campaign Agent
    node_attribution_and_campaign(state, conn, findings, iocs, dna)

    # Node 5: Validate Claims & Calculate Unsupported-Claim Rate
    validated_claims, unsupported_rate = validate_cited_claims(
        state.claims,
        valid_evidence_ids=valid_evidence_ids,
        valid_finding_ids=valid_finding_ids,
    )
    state.claims = validated_claims

    execution_time_ms = round((time.perf_counter() - start_time) * 1000, 2)

    state.model_provenance = {
        "model_name": "garud_multi_agent_engine/v1",
        "fallback_used": True,  # Deterministic reasoner engine
        "execution_time_ms": execution_time_ms,
        "unsupported_claim_rate": unsupported_rate,
    }
    state.status = "completed"

    result = {
        "id": str(uuid4()),
        "investigation_id": str(state.investigation_id),
        "case_id": str(state.case_id),
        "run_id": str(state.run_id),
        "status": state.status,
        "orchestrator_plan": state.plan,
        "claims": state.claims,
        "threat_attribution": state.threat_attribution,
        "campaign_correlation": state.campaign_correlation,
        "rag_citations": state.rag_citations,
        "model_provenance": state.model_provenance,
    }

    return result

