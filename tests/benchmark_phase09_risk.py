"""Calibration and separation benchmark for Phase 09 Explainable Risk Engine."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from analysis.risk.calibration import run_risk_calibration_benchmark


def main():
    print("=" * 70)
    print("GARUD-AI PHASE 09: RISK SCORING CALIBRATION BENCHMARK")
    print("=" * 70)

    report = run_risk_calibration_benchmark()

    print(f"\nBenchmark Status       : {report['status'].upper()}")
    print(f"Total Benign Samples   : {report['total_benign_samples']}")
    print(f"Total Malicious Samples: {report['total_malicious_samples']}")
    print(f"Mean Benign Score      : {report['avg_benign_score']:.2f} / 100")
    print(f"Mean Malicious Score   : {report['avg_malicious_score']:.2f} / 100")
    print(f"Separation Margin      : {report['separation_margin']:.2f} points")
    print(f"False Positive Rate    : {report['false_positive_rate'] * 100:.1f}%")
    print(f"False Negative Rate    : {report['false_negative_rate'] * 100:.1f}%")

    print("\n--- BENIGN SAMPLE BREAKDOWN ---")
    for b in report["benign_results"]:
        status_sym = "[PASS]" if b["pass"] else "[FAIL]"
        print(f" {status_sym} {b['name']:<32} | Score: {b['score']:>2}/100 | Tier: {b['severity']:<6} | Completeness: {b['completeness_score']}%")

    print("\n--- MALICIOUS SAMPLE BREAKDOWN ---")
    for m in report["malicious_results"]:
        status_sym = "[PASS]" if m["pass"] else "[FAIL]"
        print(f" {status_sym} {m['name']:<36} | Score: {m['score']:>2}/100 | Tier: {m['severity']:<8} | Completeness: {m['completeness_score']}%")

    print("=" * 70)

    if report["status"] != "passed":
        print("\n[ERROR] Calibration benchmark failed to meet separation criteria!")
        exit(1)
    else:
        print("\n[SUCCESS] Calibration verified: Perfect statistical separation and zero false rates.")


if __name__ == "__main__":
    main()
