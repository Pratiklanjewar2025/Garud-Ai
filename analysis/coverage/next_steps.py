"""Prioritized Forensic Next Steps Recommender.

Implements Phase 10 USP8:
- Ranks next authorized investigative tests by expected evidence gain, constraints, and safety
- Maps recommendations to identified coverage gaps and blind spots
"""
from typing import Any, Dict, List


def generate_recommended_checks(
    runner_enabled: bool,
    unvisited_activities_count: int,
    has_evasion_rules: bool,
    ioc_count: int,
    exported_components_count: int,
) -> List[Dict[str, Any]]:
    """Rank next authorized tests based on current forensic coverage gaps and safety constraints."""
    recommendations = []
    current_rank = 1

    # 1. Dynamic Runner Offline Gap
    if not runner_enabled:
        recommendations.append({
            "rank": current_rank,
            "check_id": "dynamic_isolated_kvm_execution",
            "title": "Isolated Linux KVM Dynamic Behavioral Execution",
            "description": "Execute APK inside an isolated Linux KVM emulator host with network capture to observe runtime API calls and network telemetry.",
            "expected_evidence_gain": "high",
            "safety_tier": "requires_isolated_kvm",
            "prerequisites": ["Linux host with /dev/kvm", "Segregated non-production network bridge"],
        })
        current_rank += 1

    # 2. UI State Coverage Gap
    if unvisited_activities_count > 0:
        recommendations.append({
            "rank": current_rank,
            "check_id": "interactive_digital_twin_traversal",
            "title": "Deep Digital Twin Activity & State Exploration",
            "description": f"Trigger automated UI interaction replay across {unvisited_activities_count} unvisited exported activities to reach dormant application states.",
            "expected_evidence_gain": "high",
            "safety_tier": "safe_offline",
            "prerequisites": ["Exported activities inventory", "Digital Twin explorer profile"],
        })
        current_rank += 1

    # 3. Evasion / Anti-Analysis Gap
    if has_evasion_rules:
        recommendations.append({
            "rank": current_rank,
            "check_id": "native_frida_anti_evasion_hooking",
            "title": "Native Memory & Anti-Evasion Frida Hooking",
            "description": "Instrument native libraries to hook anti-debug checks (ptrace, Build.FINGERPRINT) and bypass environment detection.",
            "expected_evidence_gain": "medium",
            "safety_tier": "requires_isolated_kvm",
            "prerequisites": ["Rooted emulator instance", "Pinned Frida instrumentation scripts"],
        })
        current_rank += 1

    # 4. External IOC & Infrastructure Pivot Gap
    if ioc_count > 0:
        recommendations.append({
            "rank": current_rank,
            "check_id": "passive_dns_c2_enrichment",
            "title": "Passive DNS & Threat Infrastructure Sink Enrichment",
            "description": f"Enrich {ioc_count} extracted indicators against threat feeds to map shared hosting infrastructure and campaign clusters.",
            "expected_evidence_gain": "medium",
            "safety_tier": "safe_offline",
            "prerequisites": ["Curated threat intelligence feeds", "Authorized network proxy"],
        })
        current_rank += 1

    # 5. Component Boundary IPC Fuzzing
    if exported_components_count > 0:
        recommendations.append({
            "rank": current_rank,
            "check_id": "ipc_intent_fuzzing",
            "title": "IPC Intent Fuzzing & Component Boundary Testing",
            "description": f"Send synthesized intents across {exported_components_count} exported components to assess intent redirection and privilege escalation boundaries.",
            "expected_evidence_gain": "low",
            "safety_tier": "safe_offline",
            "prerequisites": ["Exported components manifest"],
        })
        current_rank += 1

    return recommendations
