# GARUD-AI — Phase 07 Handoff: Malware DNA, pgvector Similarity Matching & Threat Memory

**Phase Status:** COMPLETED  
**Profile Version:** Malware DNA v1.0 (64-dimensional L2 normalized)  
**Database Vector Extension:** `pgvector` with HNSW Index (`vector_cosine_ops`)  
**Architecture:** 64-Dimensional DNA Fingerprinting + Explainable Cosine/Jaccard Similarity + Exact SHA-256 Analysis Cache + Revision-Tracked Threat Memory  
**Environment Limitation:** Windows 11 host without Linux `/dev/kvm`; `RUNNER_ENABLED=false` strictly respected (runtime telemetry accurately flagged missing in availability mask).

---

## 1. Overview & Objectives Achieved

Phase 07 delivers GARUD-AI's core USP1 (Malware DNA Fingerprinting) and USP3 (Historical Threat Memory & Exact Caching):

1. **64-Dimensional Malware DNA Vector & Feature Availability Mask (`intelligence/dna/features.py`):**
   - 8 orthogonal dimension groups capturing all static and observable facets of an APK:
     - Group 1 (Dims 0–11): Sensitive permissions (Accessibility abuse, overlay injection, SMS interception, install requests, device admin, etc.)
     - Group 2 (Dims 12–23): Decompiled code capabilities (Dynamic code loading, reflection, crypto routines, evasion, keystroke logging)
     - Group 3 (Dims 24–31): Native binary libraries, architectures (ARM64, x86), and suspicious native imports (dlopen, ptrace, execve)
     - Group 4 (Dims 32–39): Signing certificate lineage, self-signed detection, issuer/subject hashing
     - Group 5 (Dims 40–47): Resources & package identity characteristics
     - Group 6 (Dims 48–55): Threat intelligence IOC indicators (Malicious domains, IPs, URLs, threat families, C2 presence)
     - Group 7 (Dims 56–61): MITRE ATT&CK Mobile tactics (Initial Access, Persistence, Defense Evasion, Credential Access, Collection, Impact)
     - Group 8 (Dims 62–63): Digital Twin UI graph metrics (Explored screens, activated security guards)
   - L2 Unit Normalization (L2 norm = 1.0) enabling cosine similarity computation.
   - Missing-feature availability mask accurately differentiating between genuinely absent capabilities vs missing runner telemetry (`runtime_telemetry=false` when runner is offline).
   - Validated against versioned Draft 2020-12 schema `contracts/schemas/MalwareDNA.json`.

2. **Explainable Similarity Engine & pgvector Nearest-Neighbor Search (`intelligence/dna/index.py`):**
   - HNSW index on PostgreSQL `dna_profiles.feature_vector` using `vector_cosine_ops` (`m=16, ef_construction=64`).
   - Querying via SQL cosine distance operator (`<=>`).
   - Comprehensive sub-component Jaccard similarity breakdown across permissions, code rules, native libraries, certificates, and MITRE techniques.
   - Transparent relationship classification:
     - `EXACT_MATCH`: Cosine similarity >= 0.999 and identical SHA-256 / package
     - `LIKELY_VARIANT`: Cosine similarity >= 0.85 (structural lineage / polymorphic variant)
     - `RELATED_CAPABILITY`: Cosine similarity >= 0.65 (shared functional behaviors or tooling)
     - `DISTANT_OR_UNRELATED`: Cosine similarity < 0.65
   - Strict analytical distinction: similarity denotes structural/capability correlation, and **never automatically inherits a malicious verdict**.
   - Validated against versioned Draft 2020-12 schema `contracts/schemas/SimilarSample.json`.

3. **Deterministic Exact SHA-256 Analysis Cache (`intelligence/cache.py`):**
   - Deterministic cache key hashing combining:
     `SHA-256(sample_sha256 + ":" + analyzer_version + ":" + ruleset_version + ":" + intel_snapshot)`
   - Separate case-specific chain of custody: when cached artifacts are reused for a duplicate APK across different cases, a new custody transfer audit record is appended to `audit_events` with independent actor/case identifiers.
   - Preserves legal and forensic auditability without redundant processing overhead.

4. **Threat Memory & Analyst Review Workflow (`intelligence/memory.py`):**
   - Enables security analysts to review findings, record family hypotheses, and flag false positives (`is_false_positive=true`).
   - Revision-tracked audit trail: subsequent reviews of the same finding increment `revision` without destroying previous observations.
   - Calculates historical rule reliability statistics (total reviews, false-positive counts, false-positive rate) to feed future model tuning.
   - Validated against versioned Draft 2020-12 schema `contracts/schemas/FindingReview.json`.

5. **Frontend Cybersecurity UI (`frontend/src/DNAPanel.tsx`):**
   - Visual 64-dimension vector sparkbars colored by feature group with value tooltips.
   - Comprehensive feature availability mask badges (green for active, amber for missing/offline telemetry).
   - Interactive variant matching candidate list with similarity badges, sub-component radar bars, shared capabilities, and divergence points.
   - Analyst review form with real-time feedback, revision history timeline, and false-positive status chips.
   - Fully responsive design on both desktop and mobile screens.

---

## 2. API Contract Endpoints Added

| Method | Endpoint | Description | Status Code |
|---|---|---|---|
| `GET` | `/api/v1/investigations/{id}/dna` | Retrieve 64-dimensional Malware DNA profile & availability mask | 200 |
| `GET` | `/api/v1/investigations/{id}/similar` | Perform pgvector nearest-neighbor search with explainable match breakdown | 200 |
| `POST` | `/api/v1/findings/{finding_id}/review` | Record an auditable analyst review, hypothesis, and false-positive flag | 201 |
| `GET` | `/api/v1/findings/{finding_id}/reviews` | Retrieve full revision history of analyst reviews for a finding | 200 |

---

## 3. Database Schema Updates

**Migration:** `db/migrations/versions/0009_malware_dna_and_memory.py`  
**Applied Head:** `0009_malware_dna_and_memory (head)`

### Tables Added:
1. `dna_profiles`:
   - `id` (UUID PK)
   - `case_id` (FK cases.id)
   - `run_id` (FK analysis_runs.id, UNIQUE, ON DELETE CASCADE)
   - `sample_id` (FK apk_samples.id)
   - `schema_version` (VARCHAR)
   - `profile_version` (VARCHAR)
   - `dimensions` (INTEGER = 64)
   - `feature_vector` (`vector(64)`) with HNSW index `USING hnsw (feature_vector vector_cosine_ops)`
   - `feature_map` (JSONB)
   - `availability_mask` (JSONB)
   - `created_at`, `updated_at` (TIMESTAMPTZ)
2. `analysis_cache`:
   - `id` (UUID PK)
   - `cache_key` (VARCHAR(64) UNIQUE)
   - `sample_sha256` (VARCHAR(64))
   - `analyzer_version` (VARCHAR)
   - `ruleset_version` (VARCHAR)
   - `intel_snapshot` (VARCHAR)
   - `source_case_id` (FK cases.id)
   - `source_run_id` (FK analysis_runs.id)
   - `cached_artifacts` (JSONB)
   - `created_at`, `updated_at`, `expires_at` (TIMESTAMPTZ)
3. `finding_reviews`:
   - `id` (UUID PK)
   - `finding_id` (FK findings.id)
   - `case_id` (FK cases.id)
   - `sample_id` (FK apk_samples.id)
   - `analyst_id` (FK users.id)
   - `verdict` (VARCHAR: `confirmed`, `false_positive`, `suspicious`, `unresolved`)
   - `is_false_positive` (BOOLEAN)
   - `hypothesis` (TEXT)
   - `notes` (TEXT)
   - `revision` (INTEGER)
   - `created_at`, `updated_at` (TIMESTAMPTZ)

---

## 4. Verification & Testing

- Unit tests (`tests/test_phase07_dna.py`): 6/6 passed.
- Statistical Precision/Recall Benchmark (`tests/benchmark_phase07_dna.py`): Precision@3 = 100.0%, Recall@3 = 100.0%, empirically confirming the >=0.85 variant threshold.
- Intelligence unit tests (`tests/test_phase06_intelligence.py`): 11/11 passed.
- Integration smoke test (`tests/phase07_smoke.py`): Complete end-to-end verification passing all 38 assertions (including exact re-upload under separate case custody and EXACT_MATCH classification).
- Browser UI Playwright test (`tests/phase07_ui_smoke.py`): Desktop and mobile viewport tests passed; screenshots saved to `docs/screenshots/phase07-dna-desktop.png` and `docs/screenshots/phase07-dna-mobile.png`.
- Full regressions: Phase 01, Phase 02, Phase 03, Phase 05, Phase 06 smoke tests all pass 100%.

---

## 5. Next Phase Handoff

- **Next Phase:** Phase 08 — Threat Actor Attribution, Campaigns & Advanced Correlation
- **Gate Status:** Ready for user review and Phase 08 authorization.

