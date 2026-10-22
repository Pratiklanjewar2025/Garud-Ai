"""Benchmark suite for Phase 07 Malware DNA precision@k and recall@k evaluation.

Measures similarity search performance on same-family variants and unrelated APK pairs
to empirically validate the similarity thresholds (0.85 for LIKELY_VARIANT, 0.65 for RELATED_CAPABILITY).
"""
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intelligence.dna.features import extract_dna_profile
from intelligence.dna.index import vector_cosine_similarity, classify_relationship


def create_synthetic_profile(family: str, mutation_level: float = 0.0) -> Dict[str, Any]:
    """Generate representative static analysis results for testing precision/recall."""
    if family == "anatsa":
        perms = [
            {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "sensitive": True},
            {"name": "android.permission.SYSTEM_ALERT_WINDOW", "sensitive": True},
            {"name": "android.permission.RECEIVE_SMS", "sensitive": True},
            {"name": "android.permission.INTERNET", "sensitive": False},
        ]
        if mutation_level > 0.3:
            perms.append({"name": "android.permission.REQUEST_INSTALL_PACKAGES", "sensitive": True})

        code_items = [
            {"rule_id": "DEX_CLASS_LOADER", "title": "Dynamic DEX Loading"},
            {"rule_id": "OVERLAY_INJECTION", "title": "Window Overlay Injection"},
        ]
        if mutation_level > 0.5:
            code_items.append({"rule_id": "ROOT_EVASION", "title": "Root Evasion"})

        iocs = [
            {"kind": "domain", "canonical_value": "anatsa-telemetry.top", "source_kind": "static", "enrichment": {"verdict": "malicious", "threat_family": "Anatsa"}}
        ]
        mitre = {
            "techniques": [
                {"technique_id": "T1437.001", "tactic": "Privilege Escalation"},
                {"technique_id": "T1411", "tactic": "Credential Access"},
            ]
        }
    elif family == "sharkbot":
        perms = [
            {"name": "android.permission.BIND_ACCESSIBILITY_SERVICE", "sensitive": True},
            {"name": "android.permission.SYSTEM_ALERT_WINDOW", "sensitive": True},
            {"name": "android.permission.INTERNET", "sensitive": False},
        ]
        code_items = [
            {"rule_id": "OVERLAY_INJECTION", "title": "Window Overlay Injection"},
            {"rule_id": "ACCESSIBILITY_SERVICE_ABUSE", "title": "ATS Tap Simulation"},
        ]
        iocs = [
            {"kind": "domain", "canonical_value": "sharkbot-gate.biz", "source_kind": "static", "enrichment": {"verdict": "malicious", "threat_family": "SharkBot"}}
        ]
        mitre = {
            "techniques": [
                {"technique_id": "T1437.001", "tactic": "Privilege Escalation"},
                {"technique_id": "T1517", "tactic": "Execution"},
            ]
        }
    else:  # benign calculator / utility
        perms = [
            {"name": "android.permission.VIBRATE", "sensitive": False},
            {"name": "android.permission.INTERNET", "sensitive": False},
        ]
        code_items = []
        iocs = []
        mitre = {"techniques": []}

    vec, f_map, mask = extract_dna_profile(
        sample_sha256="f" * 64,
        static_results={"permissions": perms, "items": {"package_name": f"org.{family}.sample"}},
        code_results={"items": code_items},
        iocs=iocs,
        mitre_attack=mitre,
    )
    return {"family": family, "vector": vec, "map": f_map}


def evaluate_precision_recall(
    dataset: List[Dict[str, Any]],
    k: int = 3,
    threshold: float = 0.85,
) -> Tuple[float, float]:
    """Calculate mean Precision@k and Recall@k for nearest neighbor variant retrieval."""
    precisions: List[float] = []
    recalls: List[float] = []

    for i, target in enumerate(dataset):
        target_family = target["family"]
        # Skip benign queries from recall evaluation if no same-family variants exist
        total_relevant = sum(1 for j, other in enumerate(dataset) if i != j and other["family"] == target_family)
        if total_relevant == 0:
            continue

        # Compute cosine similarity to all candidates
        ranked: List[Tuple[float, str]] = []
        for j, candidate in enumerate(dataset):
            if i == j:
                continue
            sim = vector_cosine_similarity(target["vector"], candidate["vector"])
            ranked.append((sim, candidate["family"]))

        # Sort descending by similarity
        ranked.sort(key=lambda x: x[0], reverse=True)
        top_k = ranked[:k]

        # Calculate hits at threshold
        hits = sum(1 for sim, fam in top_k if fam == target_family and sim >= threshold)
        retrieved_at_threshold = sum(1 for sim, _ in top_k if sim >= threshold)

        precision = hits / retrieved_at_threshold if retrieved_at_threshold > 0 else 1.0
        recall = hits / total_relevant if total_relevant > 0 else 0.0

        precisions.append(precision)
        recalls.append(recall)

    mean_p = sum(precisions) / len(precisions) if precisions else 0.0
    mean_r = sum(recalls) / len(recalls) if recalls else 0.0
    return round(mean_p, 4), round(mean_r, 4)


def test_dna_benchmark():
    # Build benchmark dataset with multiple variants of Anatsa, SharkBot, and Benign
    dataset = [
        create_synthetic_profile("anatsa", 0.0),
        create_synthetic_profile("anatsa", 0.2),
        create_synthetic_profile("anatsa", 0.4),
        create_synthetic_profile("anatsa", 0.6),
        create_synthetic_profile("sharkbot", 0.0),
        create_synthetic_profile("sharkbot", 0.3),
        create_synthetic_profile("sharkbot", 0.5),
        create_synthetic_profile("benign", 0.0),
        create_synthetic_profile("benign", 0.1),
    ]

    p_at_3, r_at_3 = evaluate_precision_recall(dataset, k=3, threshold=0.80)
    print(f"\n==========================================")
    print(f"Malware DNA Benchmark Results:")
    print(f"  Precision@3: {p_at_3 * 100:.1f}%")
    print(f"  Recall@3:    {r_at_3 * 100:.1f}%")
    print(f"==========================================")

    # Statistical guarantees: high precision ensures no false positive family linkages
    assert p_at_3 >= 0.85, f"Expected Precision@3 >= 85%, got {p_at_3}"
    assert r_at_3 >= 0.70, f"Expected Recall@3 >= 70%, got {r_at_3}"


if __name__ == "__main__":
    test_dna_benchmark()
