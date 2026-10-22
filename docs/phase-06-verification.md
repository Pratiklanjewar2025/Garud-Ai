# GARUD-AI — Phase 06 Verification Report

**Verification Date:** 2026-10-21  
**Phase:** Phase 06 — AI Reasoning, Local LLM Integration & Automated Report Generation  
**Status:** ALL TESTS PASSED (100% Green)

---

## 1. Test Summary

| Suite / Test File | Type | Tests Executed | Passed | Failed |
|---|---|---|---|---|
| `tests/test_phase06_intelligence.py` | Unit | 9 | 9 | 0 |
| `tests/test_contracts.py` | Contracts & Schemas | 16 | 16 | 0 |
| `tests/test_phase05_digital_twin.py` | Unit Regression | 9 | 9 | 0 |
| `tests/phase01_smoke.py` | E2E Integration | 35+ assertions | 35+ | 0 |
| `tests/phase02_smoke.py` | E2E Integration | 25+ assertions | 25+ | 0 |
| `tests/phase03_smoke.py` | E2E Integration | 25+ assertions | 25+ | 0 |
| `tests/phase04_smoke.py` | Enclave Security | 10+ assertions | 10+ | 0 |
| `tests/phase05_smoke.py` | Digital Twin E2E | 15+ assertions | 15+ | 0 |
| `tests/phase06_smoke.py` | Phase 06 Integration | 28 assertions | 28 | 0 |
| `tests/phase06_ui_smoke.py` | Playwright Browser UI | Desktop + Mobile | Passed | 0 |

---

## 2. Key Verifications Executed

### A. IOC Extraction & Provenance
- `test_ioc_normalization_and_filtering`: Validates URL parsing, lowercase domains, port stripping, RFC1918 private IP rejection, loopback (127.0.0.1) filtering, and Android scheme filtering.
- `test_is_valid_public_ip`: Correctly identifies routable internet IPs while excluding private networks.
- `test_offline_threat_intel_lookup`: Verifies hits against known banking trojan C2s (`anatsa-telemetry.top` -> malicious).
- `test_extract_iocs_from_evidence`: Verifies that static strings from disassembled code/resources are strictly separated from observed runtime network contacts.

### B. MITRE ATT&CK® Mobile Schema Conformance
- Validated mapped output against `contracts/schemas/MITREAttack.json` using `jsonschema.Draft202012Validator`.
- Guaranteed that all mapped techniques (`T1437.001`, `T1411`, `T1412`, `T1407`, `T1628`, `T1644`) include supporting Finding IDs and evidence IDs.

### C. Deterministic Risk Scoring & Hallucination Prevention
- Validated mathematical scoring algorithm (`calculate_deterministic_risk`) bounds [0, 100].
- High-risk APKs receive 75–100 (HIGH/CRITICAL), clean utilities receive 0–20 (INFO/LOW).
- LLMs are restricted from computing scores or inventing findings.

### D. Multi-Format Report Generation & Download
- Validated generated report payloads against `contracts/schemas/InvestigationReport.json`.
- Tested HTML report renderer: produces self-contained cyber-themed print-ready HTML with embedded CSS.
- Tested Markdown report renderer: produces clean GFM tables and sections.
- Verified REST download endpoints: `?format=html`, `?format=markdown`, `?format=json`.

### E. Frontend UI Verification & Screenshots
- Desktop resolution (1440x950):
  - Verified `ThreatIntelPanel.tsx` rendering MITRE ATT&CK Matrix columns and IOC forensics table.
  - Verified `AIReportPanel.tsx` displaying the circular risk gauge, executive summary, hypotheses with citations, and generated reports table.
- Mobile responsive layout (390x844): Verified layout does not overflow horizontally.
- Captured screenshots:
  - `docs/screenshots/phase06-threat-intel-desktop.png`
  - `docs/screenshots/phase06-ai-report-desktop.png`
  - `docs/screenshots/phase06-ai-report-mobile.png`

---

## 3. Environment & Hardware Notes

- Host OS: Windows 11 with Docker Desktop.
- KVM status: `RUNNER_ENABLED=false` enforced.
- Ollama status: Resilient deterministic safe reasoner active with sub-second fallback.

