# GARUD-AI — Phase 10 Handoff: Forensic Chain, Differential Runs & Coverage Matrix

**Phase Status:** COMPLETED & VERIFIED  
**Current Phase:** Phase 10 — Forensic Chain of Custody, Differential Runs & Coverage Matrix  
**Database Tables Added:** `custody_events`, `differential_results`, `coverage_results`, `replay_manifests` (Migration `0012_forensic_chain_and_coverage`)  
**JSON Schemas Created:** `CustodyChain.json`, `DifferentialRun.json`, `CoverageMatrix.json`, `ReplayManifest.json`  
**OpenAPI Snapshot:** `contracts/openapi-phase10.json` (59 paths)  
**Host Environment Limitation:** Windows 11 host without `/dev/kvm`; `RUNNER_ENABLED=false` strictly preserved (dynamic runner offline telemetry explicitly accounted for in coverage denominator, blind spots, and differential environmental limitations).

---

## 1. Overview & Objectives Achieved

Phase 10 delivers GARUD-AI's core USP6 (Forensic Chain of Custody), USP7 (Contextual Evasion Detection), and USP8 (Explicit Denominator Coverage Matrix):

### A. Cryptographic Append-Only Chain of Custody (USP6)
- **Module:** `evidence/custody.py` & `evidence/export_verify.py`
- **Tamper-Evident Chaining:** Every evidence ingestion, transformation, export, and verification action is appended into the `custody_events` table as an immutable ledger.
- **SHA-256 Digest Chaining:** Each event digest cryptographically binds the previous event digest, actor ID, case ID, artifact ID, action type, forensic occurred timestamp, input/output SHA-256 hashes, environment fingerprint (OS machine, Python version, container ID, runner status), and pinned tool versions (`androguard`, `apksigner`, `jadx`, `apktool`, `risk_engine`, `forensic_chain`).
- **Chain Verification:** `verify_custody_chain` traverses the singly linked hash chain, verifies every cryptographic link, and validates disk/DB payload hashes against recorded digests.
- **Export Packaging & Tamper Detection:** `create_export_manifest`, `create_export_zip`, and `verify_export_package` enforce that any artifact file tampering, byte alteration, or manifest modification immediately fails verification (`tampered=true`, `valid=false`), fulfilling the core DoD criterion: *"Artifact tampering fails verification"*.

### B. Differential Analysis & Evasion Classification (USP7)
- **Module:** `analysis/differential/compare.py`
- **Multi-Profile Comparison:** Normalizes and compares disparate analysis profiles (e.g., static inspection vs. dynamic execution; standard vs. deep interaction).
- **Evasion vs. Dormant Classification:** Distinctly separates intentional evasion behavior (e.g. anti-emulation API calls, debugger detection checks) from untriggered dormant logic (logic that remained unexecuted due to unvisited UI activities or missing hardware sensors).
- **Transparent Environmental Caveats:** When the dynamic runner is offline (`RUNNER_ENABLED=false`), differences are explicitly tagged as `environmental_limitation`, and anti-emulation verdict is accurately set to `UNPROVEN` with explicit caveats instead of making false claims.

### C. Forensic Investigation Coverage Matrix (USP8)
- **Module:** `analysis/coverage/matrix.py` & `analysis/coverage/next_steps.py`
- **Rigorous Mathematical Denominator:** Defines the coverage denominator mathematically:
  $$\text{Forensic Coverage \%} = \frac{\sum \text{Succeeded Checks}}{\sum (\text{Attempted Checks} + \text{Available Instrumentation} + \text{Unsupported Environmental Checks})} \times 100$$
- **Blind-Spot Engine:** Retains offline subsystems (e.g., offline dynamic runner with 20 unsupported execution checks) in the denominator to transparently record blind spots, ensuring overall coverage is honest (e.g. ~40.8%) rather than inflated.
- **Safety Rule Enforced:** Under no circumstances are failed analysis stages labeled as clean or benign (`safety_verdict: failed_is_not_clean`).
- **Ranked Next Steps:** `generate_recommended_checks` suggests prioritized, authorized next testing actions ranked by expected evidence gain and safety tier (`safe_offline`, `requires_isolated_kvm`, `requires_live_telemetry`).

### D. Evidence Replay Manifest Creation & Dispatch
- **Module:** `workers/tasks/forensics.py` & `POST /api/v1/investigations/{id}/replay-request`
- Records replay parameters (emulator image, analysis profile, ruleset version, seed, action sequence, report generation inputs) in `replay_manifests`.
- Dispatches asynchronous Celery worker task (`process_replay_request`) and automatically logs a `replay_manifest_created` event in the append-only custody chain.

---

## 2. API Endpoints Delivered

| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/investigations/{id}/custody` | Investigator (Bearer) | Validates and returns full append-only cryptographic custody chain |
| `POST` | `/api/v1/investigations/{id}/custody/verify-export` | Investigator (Bearer) | Verifies export manifest and checks for artifact tampering |
| `POST` | `/api/v1/evidence/verify-export` | Investigator (Bearer) | Verifies an uploaded ZIP evidence bundle against tamper criteria |
| `GET` | `/api/v1/investigations/{id}/differential` | Investigator (Bearer) | Queries comparative profile runs, normalized differences, and evasion assessment |
| `GET` | `/api/v1/investigations/{id}/coverage` | Investigator (Bearer) | Queries coverage matrix with explicit denominator, failed stages, and ranked next checks |
| `POST` | `/api/v1/investigations/{id}/replay-request` | Investigator (Bearer) | Records reproducible execution replay manifest (returns HTTP 202) |

---

## 3. Database Schema Changes (`0012_forensic_chain_and_coverage.py`)

1. **`custody_events`**: Append-only cryptographic ledger storing event ID, case ID, investigation ID, artifact ID, actor ID, action, occurred timestamp, before/after SHA-256 hashes, previous event digest, current event digest, environment telemetry JSON, tool versions JSON, and creation timestamp.
2. **`differential_results`**: Stores comparative profile run IDs (`run_a_id`, `run_b_id`), comparison profile name, status (`completed`, `partial`, `unsupported`), normalized differences JSON, evasion assessment JSON, and environment notes JSON.
3. **`coverage_results`**: Stores overall coverage percentage, human-readable denominator definition, metric breakdowns JSON, failed stages JSON, unavailable instrumentation list JSON, and ranked recommended next checks JSON.
4. **`replay_manifests`**: Stores target APK SHA-256, emulator image, analysis profile, ruleset version, seed, recorded actions JSON, report generation inputs JSON, reproducibility flag, deviations JSON, and execution status (`recorded`, `queued`, `replaying`, `completed`, `unsupported`).

---

## 4. Frontend Integration (`frontend/src/ForensicChainPanel.tsx`)

- **Tab Integrated:** Added "Forensic Chain & Coverage" pill in `core.tsx`.
- **Top Header Banner:** Displays chain status (`VERIFIED` in emerald / `TAMPERED` in red), verified event count, tamper count, and one-click action buttons:
  - `Request Evidence Replay` modal.
  - `Verify Export Package` simulation tool.
- **Three Sub-Tabs:**
  1. **Custody Chain Sub-tab:** Interactive chronological ledger of all custody events with SHA-256 digest chaining, tool provenance badges, before/after hashes, and tamper warnings.
  2. **Differential Analysis Sub-tab:** Contextual evasion vs. dormant untriggered behavior classification, normalized divergence matrix, and environmental limitation indicators.
  3. **Coverage Matrix Sub-tab:** Interactive coverage meters across 5 core subsystems (static rules, API access, sandbox execution, UI state coverage, capture completeness), explicit denominator banner, failed stages disclosure, and ranked next authorized checks.
- **Responsive Design:** Fully responsive layout verified on 1440px desktop and 390px mobile viewport without horizontal overflow.

---

## 5. Risk Engine Calibration Note

> [!WARNING]
> **Phase 09 Risk Engine Calibration Scope Limitation:**  
> Risk engine calibration was conducted on a synthetic benchmark suite representative of real-world malware archetypes (banking trojans, spyware, stealers) and benign utilities. It demonstrates clear statistical separation between known benign patterns and known malicious indicators. However, this benchmark does **NOT** constitute proof of real-world detection on novel, obfuscated, or in-the-wild zero-day APKs. Real-world efficacy requires continuous empirical validation against diverse production telemetry and ground truth feedback.

---

## 6. Verification Summary

- **Unit Tests:** `tests/test_phase10_forensic_chain.py` — **7/7 passed in 0.18s**.
- **Integration Smoke:** `tests/phase10_smoke.py` — **All 6 sections passed 100%**.
- **UI Smoke:** `tests/phase10_ui_smoke.py` — **Desktop & mobile screenshots verified**.
- **Full Regression Suite:** Phases 01 through 09 smoke tests — **100% green without regressions**.
- **Production Web Build:** `npm run build` — Clean Vite production build with zero errors.
