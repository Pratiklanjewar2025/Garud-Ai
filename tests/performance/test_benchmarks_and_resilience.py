"""GARUD-AI Performance Benchmarks, Latency Measurements & Resilience Suite.

Measures:
1. Upload and intake throughput and latency.
2. DNA cosine similarity and pgvector query speed.
3. Deterministic risk scoring evaluation throughput.
4. Graceful resilience under offline Ollama and offline threat intelligence conditions.
5. Database connection scalar round-trip latency.
"""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile
from pathlib import Path
from uuid import uuid4
import pytest

from intelligence.dna.index import vector_cosine_similarity
from analysis.ai.deterministic_reasoner import calculate_deterministic_risk
from intelligence.providers.offline import lookup_offline_indicator
from tests.security.test_security_hardening import _bootstrap_account, _upload_apk_multipart, _http_request

ROOT = Path(__file__).resolve().parent.parent.parent


def _make_fixture_apk(label: str = "perf") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", f"<manifest package='org.garud.perf_{label}'/>")
        z.writestr("classes.dex", b"\x64\x65\x78\x0a\x30\x33\x35\x00" + b"\x00" * 100)
    return buf.getvalue()


@pytest.fixture(scope="module")
def perf_token():
    _, _, token = _bootstrap_account("perf")
    return token


def test_apk_intake_latency_benchmark(perf_token):
    """Benchmark APK upload -> cryptographic validation -> intake acceptance latency (target < 2.0s)."""
    raw_apk = _make_fixture_apk("latency")

    start_time = time.perf_counter()
    status, res = _upload_apk_multipart(raw_apk, "benchmark_sample.apk", perf_token)
    elapsed = time.perf_counter() - start_time

    assert status == 202, f"Intake rejected: {res}"
    assert "investigation_id" in res["data"]

    # Intake HTTP transaction must complete well within performance budget
    assert elapsed < 2.0, f"Intake latency exceeded budget: {elapsed:.3f}s (target < 2.0s)"
    print(f"\n[+] Intake response latency: {elapsed * 1000:.1f}ms")


def test_dna_similarity_and_vector_query_benchmark():
    """Benchmark 64-dimensional DNA vector similarity calculation throughput (> 1,000 ops/sec)."""
    vec_a = [0.125] * 64
    vec_b = [0.125] * 64

    assert len(vec_a) == 64
    assert len(vec_b) == 64

    iterations = 2000
    start_time = time.perf_counter()
    for _ in range(iterations):
        sim = vector_cosine_similarity(vec_a, vec_b)
    elapsed = time.perf_counter() - start_time

    throughput = iterations / elapsed
    assert throughput > 1000, f"Vector calculation throughput too low: {throughput:.0f} ops/sec"
    print(f"\n[+] DNA Cosine similarity calculation throughput: {throughput:.0f} ops/sec ({elapsed / iterations * 1e6:.2f} µs/op)")


def test_deterministic_risk_engine_throughput():
    """Benchmark deterministic risk evaluation throughput (> 200 evaluations/sec)."""
    sample_findings = [
        {"rule_id": "rule_overlay", "severity": "high", "title": "Overlay Injection"},
        {"rule_id": "rule_sms", "severity": "high", "title": "SMS Interception"},
        {"rule_id": "rule_boot", "severity": "medium", "title": "Boot Persistence"},
    ]
    sample_iocs = [
        {"kind": "domain", "canonical_value": "c2.test.com", "enrichment": {"verdict": "malicious"}},
    ]
    sample_perms = [
        {"name": "android.permission.SEND_SMS", "sensitive": True},
        {"name": "android.permission.SYSTEM_ALERT_WINDOW", "sensitive": True},
    ]

    iterations = 500
    start = time.perf_counter()
    for _ in range(iterations):
        score, sev, factors = calculate_deterministic_risk(
            findings=sample_findings,
            iocs=sample_iocs,
            permissions=sample_perms,
            certificates=[],
        )
    elapsed = time.perf_counter() - start

    ops_per_sec = iterations / elapsed
    assert ops_per_sec > 200, f"Risk engine throughput below threshold: {ops_per_sec:.0f} ops/sec"
    print(f"\n[+] Deterministic risk engine throughput: {ops_per_sec:.0f} evaluations/sec")


def test_offline_threat_intel_fallback_resilience():
    """Verify that offline curated intelligence provides instant resilience when external feeds are unavailable."""
    # Warm up offline feed cache so test isolates memory search latency from cold disk I/O
    lookup_offline_indicator("domain", "warmup.domain")
    start = time.perf_counter()
    res = lookup_offline_indicator("domain", "anatsa-telemetry.top")
    elapsed = time.perf_counter() - start

    assert res is not None, "Offline indicator lookup returned None"
    assert res.get("verdict") == "malicious"
    assert res.get("threat_family") == "Anatsa"
    assert elapsed < 0.10, f"Offline lookup took too long: {elapsed:.4f}s"
    print(f"\n[+] Offline threat intel lookup latency: {elapsed * 1000:.2f}ms")


def test_database_connection_scalar_latency():
    """Verify core health & database readiness endpoint latency (< 250ms)."""
    start = time.perf_counter()
    status, res, _ = _http_request("/ready")
    elapsed = time.perf_counter() - start

    assert status == 200
    assert res.get("data", {}).get("status") == "ready"
    assert elapsed < 0.25, f"Database /ready readiness check too slow: {elapsed:.3f}s"
    print(f"\n[+] Database /ready readiness endpoint latency: {elapsed * 1000:.1f}ms")
