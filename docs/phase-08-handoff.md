# GARUD-AI — Phase 08 Handoff: Cybersecurity RAG, Multi-Agent Investigation & Threat Attribution

**Phase Status:** COMPLETED & VERIFIED  
**Embedding Version:** 384-dimensional dense semantic embeddings (L2 normalized)  
**Database Vector Extension:** `pgvector` with HNSW Index (`vector_cosine_ops`, `m=16, ef_construction=64`)  
**Multi-Agent Engine:** 5-Node Stateful Directed Graph with Deterministic Evidence Reasoner Fallback  
**Attribution Model:** Hypothesis-Driven Grounded Attribution with Confidence Scoring & Conflict Tracking  
**Environment Limitation:** Windows 11 host without Linux `/dev/kvm`; `RUNNER_ENABLED=false` strictly respected (runtime telemetry offline accurately disclosed in orchestrator blind spots and evidence caveats).

---

## 1. Overview & Objectives Achieved

Phase 08 delivers GARUD-AI's core USP2 (Context-Aware Multi-Agent Cybersecurity Investigation) and USP4 (Evidence-Grounded Threat Attribution & Campaign Correlation):

1. **384-Dimensional Dense Semantic Embedder & pgvector Knowledge Store (`ai/retrieval/index.py`, `ai/retrieval/query.py`):**
   - 384-dimensional dense semantic embedding engine with L2 normalization for cosine similarity search.
   - Knowledge ingestion pipeline chunking and indexing:
     - Curated MITRE ATT&CK Mobile corpus techniques, tactics, mitigations, and detection procedures.
     - Curated Threat Actor Dossiers for major mobile banking trojan / spyware operators:
       - **TA-ANATSA** (TeaBot) — Accessibility keylogging, overlay injection, automated ATS transactions.
       - **TA-SHARKBOT** — Fast automated money transfer system (ATS), session hijacking, gesture simulation.
       - **TA-FLUBOT** (Cabassous) — SMS worm spreading, banking credential theft, dynamic DGA command-and-control.
       - **TA-XENOMORPH** — Accessibility-based credential theft, MFA code exfiltration, overlay hijacking.
     - Case Memory: Indexing verified static findings and code observations from historical investigations for semantic similarity search.
   - PostgreSQL vector table `rag_documents` with tenant isolation (`case_id IS NULL OR case_id = %s`) and HNSW index using `vector_cosine_ops`.

2. **Stateful Multi-Agent Investigation Orchestrator (`ai/agents/graph.py`):**
   - Graph architecture maintaining immutable shared investigation state (`AgentInvestigationState`):
     - **Node 1: Planner Orchestrator** — Assesses available static, code, DNA, and threat intel evidence; discovers environment limitations (`RUNNER_ENABLED=false`) and produces an auditable task execution plan with disclosed blind spots.
     - **Node 2: Static Evidence Interpreter** — Synthesizes evidence-grounded claims citing static manifest items, sensitive capabilities, and code finding IDs.
     - **Node 3: Threat Retrieval Agent** — Queries the pgvector RAG corpus for relevant MITRE ATT&CK mobile techniques and threat actor profiles based on observed APK behaviors.
     - **Node 4: Attribution and Campaign Agent** — Formulates evidence-grounded threat actor hypotheses comparing observed APK features to curated dossiers; distinguishes structural similarity from confirmed attribution; calculates supporting vs conflicting evidence and confidence levels (`unknown`, `low`, `medium`, `high`); falls back to `TA-UNKNOWN` when evidence is insufficient.
     - **Node 5: Claim Validator & Guardrails** — Calculates unsupported-claim rate; validates that every cited finding and evidence artifact actually exists in the database; redacts or flags unsupported assertions.
   - Deterministic reasoner engine executes safely and reliably without requiring external cloud APIs or heavyweight local LLM weights.

3. **Campaign Correlation & Infrastructure Clustering (`ai/agents/tools.py`):**
   - Discovers cross-case campaigns by matching:
     - Shared C2 domains and IP addresses.
     - Shared signing certificates and developer keys.
     - High-confidence Malware DNA variants (cosine similarity >= 0.85).
   - Projects a campaign graph containing typed nodes (`investigation`, `threat_actor`, `c2_domain`, `c2_ip`, `certificate`) and relationship edges.
   - Validated against versioned schema `contracts/schemas/CampaignCluster.json`.

4. **Interactive Cybersecurity Q&A (`POST /api/v1/investigations/{id}/ask`):**
   - Enables investigators to query the APK's forensic findings and cybersecurity knowledge base.
   - Answers are strictly grounded in verified static code findings and retrieved RAG knowledge chunks.
   - Includes full citations (`cited_finding_ids`, `cited_evidence_ids`, `rag_citations`).
   - Validated against versioned schema `contracts/schemas/InvestigationQA.json`.

5. **Prompt Injection & Safety Defenses (`ai/agents/validators.py`):**
   - Sanitizes and defangs adversarial injection strings (e.g., `IGNORE ALL PREVIOUS INSTRUCTIONS`, system prompt override attempts, roleplay attacks, format manipulation).
   - Zero-leakage policy: guarantees internal database secrets, JWT tokens, and connection strings are never emitted.
   - Enforces read-only tools allowlist with zero arbitrary shell execution or state mutations.

6. **Frontend Cybersecurity UI (`frontend/src/AIInvestigationPanel.tsx`):**
   - Dedicated tab **"AI Investigation & Attribution"** in the main investigation evidence workspace.
   - Multi-agent pipeline status banner with execution metrics (Attributed Actor, Confidence, Grounded Claims, RAG Citations, Campaign Clustered).
   - Disclosed analysis blind spots and runner limitation warning card.
   - Sub-tab navigation:
     - *Multi-Agent Pipeline & Claims*: Interactive list of factual and inferred claims with color-coded confidence tags and finding/evidence citation links.
     - *Threat Actor Attribution & Campaigns*: Detailed threat actor dossier card, confidence strength bar, supporting evidence, conflicting evidence, attribution caveats, and campaign graph projection.
     - *Interactive Cybersecurity Q&A (RAG)*: Chat/query interface with quick prompt pills, question submission, answer display, and clickable evidence citations.
   - Fully responsive design on desktop (1440x950) and mobile (390x844).

---

## 2. API Contract Endpoints Added

| Method | Endpoint | Description | Status Code |
|---|---|---|---|
| `POST` | `/api/v1/investigations/{id}/ai-investigation` | Queue asynchronous multi-agent investigation task | 202 Accepted |
| `GET` | `/api/v1/investigations/{id}/ai-investigation` | Retrieve full multi-agent investigation results, grounded claims, and attribution | 200 OK |
| `POST` | `/api/v1/investigations/{id}/ask` | Interactive cybersecurity Q&A grounded in verified evidence and RAG knowledge | 200 OK |
| `GET` | `/api/v1/investigations/{id}/campaigns` | Retrieve campaign correlation cluster and graph projection | 200 OK |

---

## 3. Database Changes (Migration `0010_rag_and_multi_agent.py`)

- **Table `rag_documents`**:
  - `id` (UUID PK), `case_id` (UUID nullable, references `cases.id`), `run_id` (UUID nullable, references `analysis_runs.id`).
  - `doc_type` (Text: `'mitre_technique'`, `'threat_actor'`, `'investigation_finding'`, `'analyst_note'`).
  - `title` (Text), `content` (Text), `metadata` (JSONB).
  - `embedding` (`vector(384)`, 384-dimensional semantic embedding).
  - `created_at` (DateTime TZ).
  - Indexes: `ix_rag_case_type`, `ix_rag_embedding_hnsw` (HNSW with `vector_cosine_ops`, `m=16, ef_construction=64`).
- **Table `ai_investigations`**:
  - `id` (UUID PK), `case_id` (UUID references `cases.id`), `run_id` (UUID references `analysis_runs.id`, UNIQUE), `sample_id` (UUID references `apk_samples.id`).
  - `schema_version` (Text, default `'1.0.0'`).
  - `status` (Text: `'pending'`, `'running'`, `'completed'`, `'failed'`).
  - `orchestrator_plan` (JSONB), `claims` (JSONB), `threat_attribution` (JSONB), `campaign_correlation` (JSONB), `rag_citations` (JSONB), `model_provenance` (JSONB).
  - `created_at`, `updated_at` (DateTime TZ).
- **Table `investigation_qa`**:
  - `id` (UUID PK), `case_id` (UUID references `cases.id`), `run_id` (UUID references `analysis_runs.id`), `investigation_id` (UUID references `investigations.id`).
  - `schema_version` (Text, default `'1.0.0'`).
  - `question` (Text), `answer` (Text), `confidence` (Numeric 4,3), `evidence_status` (Text), `cited_evidence_ids` (JSONB), `cited_finding_ids` (JSONB), `rag_citations` (JSONB), `model_provenance` (JSONB).
  - `created_at` (DateTime TZ).
  - Index: `ix_qa_investigation_created`.

---

## 4. Security & Safety Defenses

- **Strict Tenant & Case Isolation:**
  - AI investigations, interactive Q&A, and campaign clusters strictly enforce case ownership; cross-tenant queries return HTTP 404.
  - RAG queries enforce `case_id IS NULL OR case_id = %s`, preventing cross-tenant information leakage while allowing global MITRE and threat actor knowledge sharing.
- **Evidence-Grounded Reasoning & Zero Hallucination:**
  - Every factual claim must cite a valid `finding_id` or `evidence_id` existing in PostgreSQL.
  - Unsupported-claim rate calculation flags and tracks any uncited assertions.
  - Threat actor attribution clearly presents supporting evidence, conflicting evidence, and confidence caveats. Falls back to `TA-UNKNOWN` when evidence is ambiguous.
- **Defensive Prompt Injection Filtering:**
  - `sanitize_for_prompt` neutralizes prompt hijacking attempts, delimiters, and roleplay overrides.
- **Read-Only Agent Tools Allowlist:**
  - Agents can only query typed, read-only analytical functions (`tool_get_manifest_and_identity`, `tool_get_code_findings`, `tool_get_threat_intel_iocs`, `tool_get_malware_dna`, `tool_query_cyber_rag`, `tool_get_campaign_correlation`). Direct shell execution or database mutations are strictly prohibited.

---

## 5. Environment & Runner Limitations

- **Host Environment:** Windows 11 with Docker Desktop.
- **Linux/KVM Runner:** External runtime runner is offline (`RUNNER_ENABLED=false`).
- **Limitation Handling:**
  - Orchestrator planner explicitly lists missing dynamic behavioral telemetry under `blind_spots`.
  - Attribution agent notes dynamic telemetry absence under `attribution_caveats`.
  - UI displays amber warning banner disclosing runtime analysis limitations without failing static, code, DNA, RAG, or attribution pipelines.

---

## 6. Verification Summary

- **Unit Tests:** `tests/test_phase08_ai.py` -> 8/8 PASSED.
- **API Smoke Test:** `tests/phase08_smoke.py` -> PASSED (auth 401/404, Celery queue 202, schema validation, grounded claims, threat attribution, Q&A, prompt injection neutralization, campaign clusters).
- **UI Smoke Test:** `tests/phase08_ui_smoke.py` -> PASSED (Desktop & mobile viewport layout, tab navigation, threat actor card, interactive Q&A, screenshots captured).
- **Regression Suite:**
  - `tests/phase01_smoke.py` -> PASSED
  - `tests/phase02_smoke.py` -> PASSED
  - `tests/phase03_smoke.py` -> PASSED
  - `tests/phase05_smoke.py` -> PASSED
  - `tests/phase06_smoke.py` -> PASSED
  - `tests/phase07_smoke.py` -> PASSED
  - `tests/phase08_smoke.py` -> PASSED
