# GARUD-AI — Final Master Requirements & USP Traceability Matrix

**Project Phase:** Phase 12 Final Release Audit  
**Verification Date:** 2026-10-23  
**Status Key:**
- **VERIFIED & WORKING:** 100% implemented, integrated in API/UI, and verified by automated tests.
- **ENVIRONMENTAL LIMITATION (DISCLOSED):** Dynamic execution requiring isolated Linux/KVM host; safely decoupled with `RUNNER_ENABLED=false` on Windows 11 host, transparently tracked in coverage denominator and differential assessment.

---

## 1. Problem Statement Core Requirements (PS1–PS6)

| ID | Requirement Description | Implemented Module | API & UI Touchpoints | Automated Test Evidence | Status |
|---|---|---|---|---|---|
| **PS1** | **Static, Manifest & Resource Analysis** | `analysis/static/`, `androguard`, `apktool` | `POST /api/v1/apks`<br>`GET /api/v1/investigations/{id}/metadata`<br>Static Analysis Tab | `tests/phase02_smoke.py`<br>`tests/integration/test_e2e_investigation_lifecycle.py` | **VERIFIED & WORKING** |
| **PS2** | **Dynamic Behavioural Analysis** | `sandbox/runner/`, decoupled dynamic runner architecture | `GET /api/v1/investigations/{id}/dynamic`<br>Dynamic Sandbox Tab | `tests/phase04_smoke.py` (fail-close offline verification) | **ENVIRONMENTAL LIMITATION (DISCLOSED)** (Host lacks KVM; safe fail-close verified) |
| **PS3** | **Permission, Sensitive API & Evasion Analysis** | `analysis/static/permissions.py`<br>`analysis/static/rules.py` | `GET /api/v1/investigations/{id}/findings`<br>Static Analysis & Differential Tabs | `tests/phase03_smoke.py`<br>`tests/test_phase10_forensic_chain.py` | **VERIFIED & WORKING** |
| **PS4** | **Network, Certificate & Third-Party Library Analysis** | `analysis/static/signing.py`<br>`analysis/static/native.py`<br>`analysis/static/osv.py` | `GET /api/v1/investigations/{id}/evidence`<br>Certificate & Library Viewers | `tests/phase02_smoke.py`<br>`tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PS5** | **Threat Intelligence, Memory & Risk Scoring** | `intelligence/feeds/`<br>`intelligence/memory/`<br>`analysis/risk/engine.py` | `GET /api/v1/threat-feeds/status`<br>`POST /api/v1/investigations/{id}/threat-memory/learn`<br>`GET /api/v1/investigations/{id}/risk` | `tests/threat_feeds_smoke.py`<br>`tests/performance/test_benchmarks_and_resilience.py` | **VERIFIED & WORKING** |
| **PS6** | **Dashboard, Multi-APK Comparison, Visualization & Reports** | `analysis/comparison/engine.py`<br>`report/build.py`<br>`frontend/src/` | `POST /api/v1/comparisons`<br>`GET /api/v1/reports/{id}/download`<br>Comparison & Report Modals | `tests/phase11_smoke.py`<br>`tests/phase11_ui_smoke.py` | **VERIFIED & WORKING** |

---

## 2. Approved Unique Selling Propositions (USP1–USP8)

| USP | Innovation Title | Core Implementation | API & UI Experience | Verification Evidence | Status |
|---|---|---|---|---|---|
| **USP1** | **64-D Malware DNA Fingerprinting & Intelligence Cache** | `intelligence/dna/features.py`<br>`intelligence/dna/index.py`<br>`dna_fingerprints` table | `GET /api/v1/investigations/{id}/dna`<br>DNA Similarity Badge | `tests/phase07_smoke.py`<br>`tests/test_phase11_comparison_and_reports.py` | **VERIFIED & WORKING** |
| **USP2** | **APK Digital Twin Simulation Engine** | `analysis/digital_twin/`<br>state-machine graph traverser | `GET /api/v1/investigations/{id}/twin`<br>Digital Twin Interactive Canvas | `tests/phase05_smoke.py` | **VERIFIED & WORKING** |
| **USP3** | **Cybersecurity RAG & Threat Memory Framework** | `ai/retrieval/index.py`<br>`pgvector` 384-D document embeddings | `POST /api/v1/investigations/{id}/rag/query`<br>RAG Investigation Query Box | `tests/test_phase08_ai.py`<br>`tests/threat_feeds_smoke.py` | **VERIFIED & WORKING** |
| **USP4** | **Multi-Agent AI Investigation Engine** | `ai/agents/graph.py`<br>5-node LangGraph-style pipeline | `GET /api/v1/investigations/{id}/ai-investigation`<br>Multi-Agent Hypothesis Feed | `tests/test_phase08_ai.py` | **VERIFIED & WORKING** |
| **USP5** | **Fraud Campaign Correlation & Exfiltration Graph** | `intelligence/graph/`<br>Jaccard IOC bipartite projection | `GET /api/v1/investigations/{id}/campaign-graph`<br>Interactive Threat Graph Canvas | `tests/test_phase09_campaign_and_risk.py` | **VERIFIED & WORKING** |
| **USP6** | **Forensic Evidence Chain & Replay** | `evidence/custody.py`<br>append-only SHA-256 Merkle chain | `GET /api/v1/investigations/{id}/custody`<br>`POST /api/v1/evidence/verify-export` | `tests/test_phase10_forensic_chain.py`<br>`tests/phase10_smoke.py` | **VERIFIED & WORKING** |
| **USP7** | **Evasion-Aware Differential Analysis** | `analysis/differential/compare.py`<br>evasion vs dormant classifier | `GET /api/v1/investigations/{id}/differential`<br>Differential Analysis View | `tests/test_phase10_forensic_chain.py` | **VERIFIED & WORKING** |
| **USP8** | **Forensic Coverage & Blind-Spot Detector** | `analysis/coverage/matrix.py`<br>mathematical coverage denominator | `GET /api/v1/investigations/{id}/coverage`<br>Coverage Matrix Meters | `tests/test_phase10_forensic_chain.py`<br>`tests/phase10_ui_smoke.py` | **VERIFIED & WORKING** |

---

## 3. Implementation PDF Detailed Tasks (PDF01–PDF25)

| Task ID | Specification Item | Primary Code Location | Test Coverage | Status |
|---|---|---|---|---|
| **PDF01** | APK metadata extraction (Package, Version, SDK) | `analysis/static/manifest.py` | `tests/phase02_smoke.py` | **VERIFIED & WORKING** |
| **PDF02** | MD5, SHA-1, SHA-256 cryptographic digests | `api/app/storage/apk.py` | `tests/phase01_smoke.py` | **VERIFIED & WORKING** |
| **PDF03** | Android permissions analysis & dangerous flags | `analysis/static/permissions.py` | `tests/phase02_smoke.py` | **VERIFIED & WORKING** |
| **PDF04** | Manifest components inventory (Act/Svc/Rec/Prov) | `analysis/static/manifest.py` | `tests/phase02_smoke.py` | **VERIFIED & WORKING** |
| **PDF05** | Certificate & signing verification (v1/v2/v3) | `analysis/static/signing.py` | `tests/phase02_smoke.py` | **VERIFIED & WORKING** |
| **PDF06** | Static code decompilation & DEX analysis | `workers/tasks/static.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF07** | Hardcoded secrets, keys, and credentials | `analysis/static/secrets.py` | `tests/phase02_smoke.py` | **VERIFIED & WORKING** |
| **PDF08** | URL, IP, and domain extraction from bytecode | `intelligence/iocs.py` | `tests/phase06_smoke.py` | **VERIFIED & WORKING** |
| **PDF09** | Suspicious API calls (Reflection, Crypto, Shell) | `analysis/static/rules.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF10** | Accessibility service abuse detection | `analysis/static/rules.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF11** | SMS/OTP interception & reading patterns | `analysis/static/rules.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF12** | Overlay attack & screen hijacking detection | `analysis/static/rules.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF13** | Device administrator capability analysis | `analysis/static/rules.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF14** | Dynamic runtime behavioral execution | `sandbox/runner/` | `tests/phase04_smoke.py` | **ENVIRONMENTAL LIMITATION (DISCLOSED)** |
| **PDF15** | Network traffic PCAP capture & domain DNS | `sandbox/runner/` | `tests/phase04_smoke.py` | **ENVIRONMENTAL LIMITATION (DISCLOSED)** |
| **PDF16** | Data exfiltration detection | `analysis/risk/engine.py` | `tests/phase09_smoke.py` | **VERIFIED & WORKING** |
| **PDF17** | Firebase & cloud service misconfiguration | `analysis/static/rules.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF18** | Obfuscation, packer & anti-analysis detection | `analysis/static/native.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF19** | Native shared library analysis (.so ELF) | `analysis/static/native.py` | `tests/phase03_smoke.py` | **VERIFIED & WORKING** |
| **PDF20** | *Not present in source specification* | N/A | N/A | **Omitted by Design** |
| **PDF21** | *Not present in source specification* | N/A | N/A | **Omitted by Design** |
| **PDF22** | Automated IOC extraction & validation | `intelligence/iocs.py` | `tests/phase06_smoke.py` | **VERIFIED & WORKING** |
| **PDF23** | MITRE ATT&CK Mobile matrix mapping (v14.1) | `intelligence/attack_mapping.py` | `tests/phase06_smoke.py` | **VERIFIED & WORKING** |
| **PDF24** | Explainable Risk Assessment (0–100 score) | `analysis/risk/engine.py` | `tests/phase09_smoke.py` | **VERIFIED & WORKING** |
| **PDF25** | Final forensic report export (PDF, HTML, MD, JSON) | `report/build.py` | `tests/phase11_smoke.py` | **VERIFIED & WORKING** |

---

## 4. Pre-Phase 11 Major Enhancements

| Enhancement | Description | Implemented Module | Test Evidence | Status |
|---|---|---|---|---|
| **Live Threat Feeds** | Periodic ingestion from MalwareBazaar, URLhaus, AbuseIPDB with offline cache fallback | `intelligence/feeds/` | `tests/threat_feeds_smoke.py` | **VERIFIED & WORKING** |
| **Expanded Threat Memory** | 64-D pgvector self-learning feedback loop for continuous variant detection | `intelligence/memory/` | `tests/threat_feeds_smoke.py` | **VERIFIED & WORKING** |

---

## 5. Security, Infrastructure & Deployment Requirements

| Requirement | Implementation Details | Test Evidence | Status |
|---|---|---|---|
| **Role-Based Auth & Session Rotation** | Argon2id hashing, JWT access tokens with refresh token rotation | `tests/phase01_smoke.py` | **VERIFIED & WORKING** |
| **Tenant Isolation** | Strict case ownership checks returning 404 for foreign specimens | `tests/security/test_security_hardening.py` | **VERIFIED & WORKING** |
| **Malicious APK Shielding** | Zip slip, zip bomb, traversal guards, corrupted headers rejection | `tests/security/test_security_hardening.py` | **VERIFIED & WORKING** |
| **Adversarial Prompt Injection Defense** | Injection token stripping, prompt defanging, deterministic reasoner grounding | `tests/security/test_prompt_injection.py` | **VERIFIED & WORKING** |
| **Production Docker Deployment** | Resource limits, `read_only: true`, `no-new-privileges`, `infra/compose.prod.yaml` | `docker compose config` | **VERIFIED & WORKING** |
| **Disaster Recovery & Backup** | Automated pg_dump backup with cryptographic SHA-256 verification | `scripts/backup_db.py`<br>`scripts/restore_db.py` | **VERIFIED & WORKING** |
| **Frontend Production Build** | Vite + React 18 + TypeScript strict type-checking | `npm --prefix frontend run build` | **VERIFIED & WORKING** (0 errors) |

