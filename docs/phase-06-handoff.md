# GARUD-AI — Phase 06 Handoff: AI Reasoning, Threat Intelligence & Automated Reporting

**Phase Status:** COMPLETED  
**Corpus Version:** MITRE ATT&CK® Mobile matrix v14.1  
**Architecture:** Deterministic Evidence-Grounded AI Reasoner + Offline Threat Feed + Local LLM Enclave + Automated Multi-Format Report Generator  
**Environment Limitation:** Windows 11 host without Linux `/dev/kvm`; `RUNNER_ENABLED=false` remains enforced.

---

## 1. Overview & Objectives Achieved

Phase 06 establishes GARUD-AI's evidence-grounded AI reasoning engine, threat intelligence correlation, adversary technique mapping, and forensic report generation:

1. **Curated Threat Intelligence Provider:**
   - Curated offline threat feed (`intelligence/providers/data/threat_feed.json`) containing known Android banking trojan C2s (Anatsa, SharkBot, FluBot, Hydra, etc.).
   - Resilient caching table (`threat_intel_cache`) with TTL and multi-provider extensibility (VirusTotal, OTX).
2. **IOC Normalization & Extraction:**
   - Deterministic normalization of hashes, certificates, public IPv4 addresses, domains, and URLs.
   - Rejection of private RFC1918 addresses, loopbacks (127.0.0.1), multicast, and Android framework namespaces (`schemas.android.com`, `android.intent.*`).
   - Strict provenance differentiation: static code strings vs observed runtime network contacts.
3. **MITRE ATT&CK® Mobile v14.1 Mapping:**
   - Rule engine mapping verified code findings, sensitive permissions, and Digital Twin guards to official MITRE ATT&CK Mobile techniques (e.g., T1437 Accessibility Service, T1411 Input Overlay, T1412 SMS Capture, T1407 Dynamic Code Loading, T1628 Device Admin, T1644 Financial Fraud).
   - Strict citation of supporting Finding IDs and evidence IDs; zero hallucinated mappings.
   - Validated against versioned Draft 2020-12 schema `contracts/schemas/MITREAttack.json`.
4. **Deterministic Risk Scoring (Auditable Math):**
   - Pure mathematical risk score (0–100) and severity rating (`info`, `low`, `medium`, `high`, `critical`) derived from code finding severity weights, sensitive permissions, threat feed matches, certificate anomalies, and Digital Twin guards.
   - Hard guarantee: Local LLMs never compute numerical scores or invent findings.
5. **Prompt Injection Defenses & AI Insights:**
   - Filter directive sanitization (`sanitize_for_prompt`) stripping control sequences, XML boundaries, and prompt-injection instructions.
   - Local Ollama client with structured JSON schema output and automated 3-second fallback to `deterministic_reasoner.py` when Ollama is offline or uninstalled.
6. **Multi-Format Forensic Reports:**
   - Generates Executive and Technical investigation reports in JSON, HTML, and Markdown.
   - Self-contained, cyber-themed, print-ready HTML exports with dark styling, ATT&CK matrices, IOC tables, and explicit scope/limitations disclosures.
   - REST endpoints for listing, retrieval, and format downloads (`?format=html`, `?format=markdown`, `?format=json`).
   - Validated against versioned Draft 2020-12 schema `contracts/schemas/InvestigationReport.json`.
7. **Frontend Cybersecurity UI:**
   - `ThreatIntelPanel.tsx`: Interactive MITRE ATT&CK Mobile matrix, tactic columns, technique inspection drawer with finding citations, and searchable IOC forensics table.
   - `AIReportPanel.tsx`: Circular risk score gauge, AI reasoning summary, behavioral hypotheses, mitigation recommendations, and report downloader.

---

## 2. API Contract Endpoints Added

| Method | Endpoint | Description | Status Code |
|---|---|---|---|
| `GET` | `/api/v1/investigations/{id}/iocs` | List extracted & normalized IOCs with threat feed verdicts | 200 |
| `GET` | `/api/v1/investigations/{id}/mitre` | Retrieve evidence-grounded MITRE ATT&CK Mobile mappings | 200 |
| `POST` | `/api/v1/investigations/{id}/enrich` | Queue asynchronous threat enrichment task via Celery | 202 |
| `POST` | `/api/v1/investigations/{id}/reports` | Generate an Executive or Technical investigation report | 201 |
| `GET` | `/api/v1/investigations/{id}/reports` | List generated forensic reports for the investigation | 200 |
| `GET` | `/api/v1/investigations/{id}/reports/{report_id}` | Retrieve individual investigation report details | 200 |
| `GET` | `/api/v1/investigations/{id}/reports/{report_id}/download` | Download report as HTML, Markdown, or JSON | 200 |
| `GET` | `/api/v1/investigations/{id}/ai-insights` | Get structured AI insights with model provenance | 200 |

---

## 3. Database Schema Updates

**Migration:** `db/migrations/versions/0008_intelligence_and_reports.py`  
**Applied Head:** `0008_intelligence_and_reports (head)`

- `investigation_reports`:
  - `id` (UUID PK), `case_id`, `run_id`, `sample_id`
  - `schema_version` VARCHAR(16)
  - `report_type` VARCHAR(32) ('executive' / 'technical')
  - `format` VARCHAR(16) ('json' / 'html' / 'markdown')
  - `title` VARCHAR(255)
  - `risk_score` INTEGER
  - `risk_severity` VARCHAR(32)
  - `summary` TEXT, `executive_summary` TEXT
  - `ai_insights` JSONB, `attack_matrix` JSONB, `ioc_summary` JSONB
  - `limitations` JSONB, `evidence_manifest` JSONB
  - `created_at`, `updated_at` TIMESTAMPTZ
- `threat_intel_cache`:
  - `id` (UUID PK), `ioc_kind` VARCHAR(32), `canonical_value` VARCHAR(512)
  - `provider` VARCHAR(64), `verdict` VARCHAR(32), `confidence` DOUBLE PRECISION
  - `threat_family` VARCHAR(128), `threat_type` VARCHAR(128), `tags` JSONB, `metadata` JSONB
  - `first_seen`, `last_seen`, `expires_at`, `created_at`, `updated_at` TIMESTAMPTZ
  - Unique index: `(ioc_kind, canonical_value, provider)`

---

## 4. Verification & Integrity Checklist

- [x] Unit tests: `tests/test_phase06_intelligence.py` (9 tests passed).
- [x] Contract tests: `tests/test_contracts.py` (16 tests passed including OpenAPI snapshot).
- [x] Integration smoke test: `tests/phase06_smoke.py` (passed completely).
- [x] Browser UI smoke test: `tests/phase06_ui_smoke.py` (Playwright verified and screenshots captured).
- [x] Full regression suite: Phases 01, 02, 03, 04, 05 all passing without regressions.
- [x] Zero fabricated findings or hallucinated risk scores.
- [x] Missing runtime coverage clearly documented as unobserved.

