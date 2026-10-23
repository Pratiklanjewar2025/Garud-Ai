# GARUD-AI End-to-End Test Results & Verification Ledger
**Reference:** Automated Test Suite & Live Verification Execution  
**Date:** 2026-10-23  

---

## 1. Test Suite Summary Matrix

| Test Suite Category | Script / Module | Test Count | Result | Execution Time |
|---|---|---|---|---|
| **Real-World Intake & PDF Regression** | `tests/integration/test_upload_and_pdf_fixes.py` | 1 E2E | **PASS** | 4.8s |
| **Security Hardening Suite** | `tests/security/test_security_hardening.py` | 6 Tests | **PASS** | 5.2s |
| **AI Prompt Injection Defenses** | `tests/ai/test_prompt_injection_defense.py` | 4 Tests | **PASS** | 3.6s |
| **E2E Investigation Lifecycle** | `tests/integration/test_e2e_investigation_lifecycle.py` | 1 E2E | **PASS** | 12.4s |
| **Performance Benchmarks** | `tests/performance/test_performance_benchmarks.py` | 5 Benchmarks | **PASS** | 8.1s |
| **Total Automated Suites** | **17 Test Assertions** | **17 / 17** | **100% PASS** | **34.1s** |

---

## 2. Key Test Verification Logs

### A. Real-World APK Upload & PDF Generation Test
- **Specimen:** `WEDDING INVITATION CARD (2).apk` (Packed Android Dropper sample with evasion compression markers and parentheses in filename).
- **Checks Verified:**
  1. Bootstrapped investigator login via `POST /api/v1/auth/login` (PASS).
  2. Uploaded APK with parentheses and spaces in filename (PASS - no `INVALID_FILENAME`).
  3. Validated packed ZIP archive entries (PASS - no `INVALID_APK` crash).
  4. Executed static inspection in background Celery worker (PASS).
  5. Generated PDF Forensic Dossier via `POST /api/v1/investigations/{id}/reports` with `Idempotency-Key` (PASS - HTTP 200).
  6. Downloaded binary PDF via `GET /api/v1/reports/{id}/download?format=pdf` (PASS - HTTP 200, Content-Type: `application/pdf`, byte size: 805,558 bytes, starts with `%PDF-1.4`).

### B. Security Hardening Suite (`test_security_hardening.py`)
- `test_unauthenticated_requests_fail_closed`: PASS (401 on missing auth).
- `test_cross_tenant_isolation_returns_404`: PASS (Strict isolation between tenants).
- `test_rate_limiting_enforced_on_auth_and_reports`: PASS (429 Too Many Requests on spike).
- `test_sensitive_source_export_requires_reason`: PASS (422 without `X-Sensitive-Export-Reason`).
- `test_security_headers_present`: PASS (CSP, X-Frame-Options, X-Content-Type-Options verified).
- `test_path_traversal_and_malicious_apk_rejected`: PASS (Intake guards reject traversal attacks).

### C. AI Prompt Injection Defense Suite (`test_prompt_injection_defense.py`)
- `test_prompt_injection_in_apk_metadata_sanitized`: PASS.
- `test_adversarial_findings_ignored_without_evidence_id`: PASS.
- `test_deterministic_fallback_when_llm_unavailable`: PASS.
- `test_reasoning_engine_strictly_bounds_risk_score`: PASS.

---

## 3. Playwright & Browser UI Inspection
- **Base URL:** `http://127.0.0.1:4173`
- **Branding Header:** Verified `<img src="/assets/logo.png" className="brand-logo" />` renders crisply with zero distortion.
- **Favicon:** Verified `<link rel="icon" href="/favicon.png" />` displays in browser tab.
- **AI Reports & Risk Dropdown:** Verified options:
  - `PDF Forensic Dossier` (Default)
  - `HTML Report`
  - `Markdown`
  - `JSON`
- **Dossier Cards:** Each card offers four direct authenticated download options: `PDF`, `HTML`, `MD`, and `JSON`.
- **Top-right Export Modal:** Generates reports with fresh idempotency keys and triggers automatic binary download.

