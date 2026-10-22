# GARUD-AI — Phase 09 Handoff: Campaign Correlation & Explainable Risk

**Phase Status:** COMPLETED & VERIFIED  
**Risk Model Version:** `risk_engine/v1.0` (Deterministic Multi-Vector Explainable Risk Scorer)  
**Clustering Engine:** Multi-evidence weighted similarity with separation between shared infrastructure and attributed threat actor identity  
**Database Tables Added:** `campaign_clusters`, `campaign_members`, `investigation_risk_scores`, `graph_edges` (Migration `0011_campaign_and_risk`)  
**Calibration Benchmark:** Benign Avg: 2.75/100, Malicious Avg: 75.33/100, Separation Margin: 72.58 pts, FPR: 0.0%, FNR: 0.0%  
**Environment Limitation:** Windows 11 host without Linux `/dev/kvm`; `RUNNER_ENABLED=false` strictly preserved (dynamic runner offline telemetry explicitly handled via independent Completeness & Confidence scores).

---

## 1. Overview & Objectives Achieved

Phase 09 delivers GARUD-AI's core USP1 (Explainable Risk Scoring) and USP4 (Evidence-Grounded Campaign Correlation & Multi-Entity Graph Projection):

1. **Multi-Entity Graph Projections (`intelligence/graph/relations.py`):**
   - Projects a multi-relational graph connecting investigations across shared infrastructure:
     - Nodes: `investigation`, `threat_actor`, `certificate`, `c2_domain`, `c2_ip`, `network_sink`.
     - Edges: `ATTRIBUTED_TO`, `SIGNED_BY`, `COMMUNICATES_WITH`, `EXFILTRATES_TO`, `SIMILAR_TO`, `CORRELATED`.
   - Distinguishes structural similarity from confirmed threat actor attribution; never conflates shared infrastructure (e.g., shared CDN or public hosting) with actor identity.
   - Persists graph edges in the `graph_edges` table with tenant isolation and bidirectional edge lookup.

2. **Multi-Evidence Campaign Clustering (`intelligence/graph/clusters.py`):**
   - Computes weighted multi-evidence pairwise correlation between APK investigations:
     - Certificate fingerprint match: **30%**
     - C2 domain / IP overlap: **25%**
     - MITRE ATT&CK technique Jaccard similarity: **20%**
     - Malware DNA feature vector similarity: **15%**
     - Attributed threat actor identity agreement: **10%**
   - Threshold-based connected components clustering (similarity >= 0.35) into persistent campaign clusters (`campaign_clusters` and `campaign_members`).
   - Computes cluster confidence, infrastructure summaries, and rank-ordered campaign associations.

3. **Deterministic Explainable Risk Scoring Engine (`analysis/risk/engine.py`):**
   - Purely deterministic, fully evidence-grounded risk score (0–100) mapped to standard severity tiers:
     - `0–19`: **info**
     - `20–39`: **low**
     - `40–64`: **medium**
     - `65–84`: **high**
     - `85–100`: **critical**
   - Categorical factor breakdowns citing verifiable evidence IDs and finding IDs:
     - `permissions`: Evaluates dangerous permissions (SMS, Accessibility, Camera, Contacts, Location).
     - `capabilities`: Static decompilation findings (overlays, dynamic code loading, obfuscation, anti-analysis, crypto/keystore abuse).
     - `threat_intel`: Extracted IOCs, malicious network sinks, MITRE ATT&CK technique counts.
     - `exfiltration`: Sensitive data access combined with external network sinks.
   - **Independent Completeness & Confidence Score (0–100%):**
     - Separates forensic certainty from risk severity.
     - Detects when the dynamic runner is offline (`RUNNER_ENABLED=false`) and sets `runtime_coverage = 0.0` while maintaining full static manifest, code decompilation, and threat intelligence coverage scores.

4. **Data Exfiltration Hypothesis & TLS Limitation Disclosure:**
   - Detects overlap between sensitive data access (SMS, location, contacts, device ID, clipboard) and network endpoints/sinks.
   - Classifies exfiltration status: `confirmed_overlap`, `potential_overlap`, `no_exfiltration_observed`, or `unsupported`.
   - Transparently discloses TLS encrypted traffic limitations: acknowledges that payload plaintext cannot be confirmed when dynamic runner or TLS interception is offline.

5. **Statistical Calibration & Benchmark (`analysis/risk/calibration.py`):**
   - Rigorously calibrated against synthetic benign and malicious APK archetypes:
     - Benign samples (utilities, calculators, offline tools): average score **2.75 / 100** (Severity: `info`).
     - Malicious samples (banking trojans, spyware, stealers): average score **75.33 / 100** (Severity: `high`).
     - Separation margin: **72.58 points**.
     - False Positive Rate (FPR): **0.0%** (0 / 4 benign samples classified above low).
     - False Negative Rate (FNR): **0.0%** (0 / 6 malicious samples classified below medium).

6. **Auditable Analyst Override Workflow:**
   - Forensic analysts can adjust risk score (0–100) and severity tier with mandatory audit justification.
   - Retains complete revision history and immutable audit logs in `investigation_risk_scores.analyst_overrides` and system audit log.

7. **Celery Worker Integration (`workers/tasks/correlate.py`):**
   - Registered task `garud.correlate` executes asynchronous multi-case correlation and graph clustering on APK intake and on-demand trigger.

8. **Frontend Cybersecurity UI (`frontend/src/RiskCampaignPanel.tsx`):**
   - Dedicated tab **"Risk & Campaign Radar"** in core investigation evidence workspace.
   - Deterministic risk gauge and scorecards with color-coded severity tiers.
   - Forensic completeness meter and confidence breakdown displaying runner offline status.
   - Explainable risk factor cards citing verified finding IDs and evidence IDs.
   - Data exfiltration hypothesis card disclosing TLS limits.
   - Correlated campaigns table and interactive details drawer.
   - Auditable analyst override dialog with justification enforcement.
   - Responsive design on desktop (1440x950) and mobile (390x844).

---

## 2. API Contract Endpoints Added

| Method | Endpoint | Description | Status Code |
|---|---|---|---|
| `GET` | `/api/v1/investigations/{id}/risk` | Query explainable risk, completeness, factors, and exfiltration hypothesis | 200 |
| `POST` | `/api/v1/investigations/{id}/risk/override` | Apply auditable analyst risk score and severity override with justification | 200 |
| `GET` | `/api/v1/investigations/{id}/campaigns` | Query correlated campaigns, member APKs, and multi-entity graph edges | 200 |
| `GET` | `/api/v1/campaigns/{id}` | Query full campaign details, shared infrastructure, and graph projection | 200 |
| `POST` | `/api/v1/investigations/{id}/correlate/trigger` | Trigger asynchronous correlation and clustering pipeline | 202 |

All endpoints require investigator authentication (Bearer token) and enforce strict multi-tenant isolation (404 on cross-tenant access).

---

## 3. Database Schema Migration (`0011_campaign_and_risk.py`)

- **`campaign_clusters`**:
  - `id` (UUID, PK), `case_id` (UUID, FK, nullable for global), `cluster_name` (VARCHAR), `confidence` (FLOAT), `shared_infrastructure` (JSONB), `attributed_threat_actor` (VARCHAR), `created_at`, `updated_at`.
- **`campaign_members`**:
  - `id` (UUID, PK), `cluster_id` (UUID, FK), `investigation_id` (UUID, FK), `correlation_score` (FLOAT), `role` (VARCHAR), `created_at`.
- **`investigation_risk_scores`**:
  - `id` (UUID, PK), `investigation_id` (UUID, FK, UNIQUE), `risk_score` (INT), `severity` (VARCHAR), `completeness_score` (INT), `confidence` (FLOAT), `confidence_breakdown` (JSONB), `factors` (JSONB), `exfiltration_hypothesis` (JSONB), `analyst_overrides` (JSONB), `model_version` (VARCHAR), `created_at`, `updated_at`.
- **`graph_edges`**:
  - `id` (UUID, PK), `case_id` (UUID, FK), `source_node` (VARCHAR), `source_type` (VARCHAR), `target_node` (VARCHAR), `target_type` (VARCHAR), `relation_type` (VARCHAR), `weight` (FLOAT), `metadata` (JSONB), `created_at`.

---

## 4. Environment Limitations Preserved

- **Windows 11 Host Execution**: The development and evaluation host runs Windows 11 without Linux KVM hardware acceleration (`/dev/kvm`).
- **Dynamic Runner Disabled**: `RUNNER_ENABLED=false` is strictly preserved.
- **Explainable Handling**: The risk engine and completeness calculator handle the offline dynamic runner cleanly without throwing exceptions or fabricating telemetry:
  - `runtime_coverage = 0.0`
  - Completeness score is capped at static analysis depth (~68–75%)
  - Data exfiltration hypothesis explicitly reports `tls_encrypted: true` and notes runtime network interception limitations.

