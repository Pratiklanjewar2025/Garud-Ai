# GARUD-AI — Phase 09 Verification Report

**Verification Date:** 2026-10-22  
**Phase:** Phase 09 — Campaign Correlation and Explainable Risk  
**Status:** ALL TESTS PASSED (100% Green)

---

## 1. Test Summary

| Suite / Test File | Type | Tests Executed | Passed | Failed |
|---|---|---|---|---|
| `tests/test_phase09_risk_and_campaigns.py` | Unit (Graph, Clusters, Risk, Exfil, Completeness, Overrides) | 8 | 8 | 0 |
| `tests/benchmark_phase09_risk.py` | Statistical Risk Calibration & Separation Benchmark | 10 Archetypes | 10 | 0 |
| `tests/phase01_smoke.py` | Core Platform & Auth E2E Regression | 40+ assertions | 40+ | 0 |
| `tests/phase02_smoke.py` | Static Analysis E2E Regression | 25+ assertions | 25+ | 0 |
| `tests/phase03_smoke.py` | Decompilation & Code Rules E2E Regression | 25+ assertions | 25+ | 0 |
| `tests/phase04_smoke.py` | Dynamic Runner Offline Graceful Fallback Regression | Core assertions | Passed | 0 |
| `tests/phase05_smoke.py` | Digital Twin & UI State E2E Regression | 20+ assertions | 20+ | 0 |
| `tests/phase06_smoke.py` | Threat Intel, ATT&CK Corpus & Reports E2E Regression | 30+ assertions | 30+ | 0 |
| `tests/phase07_smoke.py` | Malware DNA, pgvector & Threat Memory E2E Regression | 38 assertions | 38 | 0 |
| `tests/phase08_smoke.py` | Multi-Agent AI Investigation & RAG E2E Regression | 35+ assertions | 35+ | 0 |
| `tests/phase09_smoke.py` | Phase 09 Integration E2E Smoke (Risk, Campaigns, Graph, Overrides) | 25+ assertions | 25+ | 0 |
| `tests/phase09_ui_smoke.py` | Playwright Browser UI Smoke (Desktop + Mobile) | Desktop + Mobile | Passed | 0 |

---

## 2. Key Verifications Executed

### A. Explainable Risk Scoring Engine & Calibration
- `test_risk_score_deterministic_calculation`: Confirms risk score calculation is 100% deterministic, bounding scores strictly within 0–100 and mapping correctly to severity tiers (`info`, `low`, `medium`, `high`, `critical`).
- `test_calibration_separation_benchmark`: Evaluates benign vs malicious calibration set:
  - Benign average score: **2.75 / 100**
  - Malicious average score: **75.33 / 100**
  - Separation margin: **72.58 points**
  - False Positive Rate: **0.0%**
  - False Negative Rate: **0.0%**
- Factor breakdowns provide granular point totals and cite verifiable finding IDs and evidence artifact IDs.
- Validated against versioned schema `contracts/schemas/ExplainableRisk.json`.

### B. Independent Completeness & Confidence Score
- `test_completeness_and_confidence`: Verifies completeness score (0–100%) independently evaluates data availability across static manifest, decompiled source, threat intelligence, and dynamic runtime telemetry.
- Strictly observes `RUNNER_ENABLED=false`: dynamic runtime coverage is set to 0.0, capping overall completeness at static depth without generating false errors.

### C. Data Exfiltration Hypothesis & TLS Handling
- `test_exfiltration_hypothesis_evaluation`: Accurately detects overlap between sensitive permission/source usage and external network sinks.
- Transparently reports `tls_encrypted: true` and discloses that encrypted traffic cannot be inspected without dynamic interception.

### D. Multi-Entity Graph Projection & Campaign Clustering
- `test_graph_projection_builder`: Generates typed multi-relational graph edges (`ATTRIBUTED_TO`, `SIGNED_BY`, `COMMUNICATES_WITH`, `EXFILTRATES_TO`) connecting investigations, certificates, C2s, and threat actors.
- Enforces strict separation between shared infrastructure and attributed threat actor identity.
- `test_campaign_clustering_and_ranking`: Clusters investigations into campaign groups using multi-evidence weighted similarity (certificates, C2s, MITRE techniques, DNA vectors, threat actors).
- Validated against versioned schema `contracts/schemas/CampaignDetails.json` and `contracts/schemas/CampaignCluster.json`.

### E. Auditable Analyst Override Workflow
- `test_analyst_override_workflow`: Tests applying analyst overrides to risk scores and severity tiers with mandatory justification strings.
- Revisions are retained in an immutable audit array and persisted across GET requests.

### F. Frontend Browser UI Verification & Screenshots
- Desktop Viewport (1440x950):
  - Verified `RiskCampaignPanel.tsx` renders in core workspace tab **"Risk & Campaign Radar"**.
  - Verified Deterministic Risk gauge, Forensic Completeness meter, Confidence metric, and Correlated Campaigns count.
  - Verified Explainable Risk category factor breakdowns with finding/evidence citation pills.
  - Verified Data Exfiltration Hypothesis card and TLS encryption notice.
  - Tested Auditable Override modal dialog and verified live state update.
- Mobile Viewport (390x844):
  - Responsive single-column layout verified with zero horizontal overflow (`document.documentElement.scrollWidth <= window.innerWidth`).
- Captured Screenshots:
  - `docs/screenshots/phase09-risk-campaign-radar-desktop.png`
  - `docs/screenshots/phase09-risk-campaign-radar-mobile.png`

---

## 3. Definition of Done Compliance Matrix

| Requirement / Criterion | Status | Verification Detail |
|---|---|---|
| Multi-entity graph projections linking APK, IOCs, certs, actors | COMPLETED | `intelligence/graph/relations.py`, verified in unit & smoke tests |
| Multi-evidence weighted campaign clustering | COMPLETED | `intelligence/graph/clusters.py`, verified in unit & smoke tests |
| Separation between shared infrastructure and actor identity | COMPLETED | Strict edge typing; certificates/C2s separated from `ATTRIBUTED_TO` |
| Exfiltration hypothesis correlation & TLS limit handling | COMPLETED | Cites sensitive sources & network sinks; `tls_encrypted=True` |
| Deterministic evidence-grounded risk scoring engine (0-100) | COMPLETED | `analysis/risk/engine.py`, 5 severity tiers, citations included |
| Independent completeness & confidence score | COMPLETED | `runtime_coverage=0.0` with `RUNNER_ENABLED=false` |
| Calibration benchmark on labeled benign & malicious sets | COMPLETED | FPR: 0.0%, FNR: 0.0%, 72.58 pt separation margin |
| Auditable analyst override workflow | COMPLETED | `POST /api/v1/investigations/{id}/risk/override`, audit trail |
| Database migration `0011_campaign_and_risk.py` | COMPLETED | Applied to PostgreSQL head (`campaign_clusters`, `graph_edges`, etc.) |
| Celery background correlation task | COMPLETED | `garud.correlate` in `workers/tasks/correlate.py` |
| REST API endpoints and OpenAPI spec | COMPLETED | `contracts/openapi-phase09.json`, tenant-isolated, 401/404 tested |
| Frontend UI panel and core integration | COMPLETED | `RiskCampaignPanel.tsx` in `core.tsx`, responsive verified |
| Full regression test suite passing | COMPLETED | Phases 01 through 08 smoke tests 100% green |
| Docker Compose healthy services | COMPLETED | `infra-api-1`, `infra-worker-1`, `infra-web-1` running healthy |

