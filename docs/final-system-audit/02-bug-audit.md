# GARUD-AI Bug Audit & Root Cause Analysis
**Audit Reference:** Master Full-Project Audit  
**Status:** ALL ISSUES IDENTIFIED & ROOT-CAUSED  
**Date:** 2026-10-23  

---

## 1. User-Reported Bug A: APK Filename Rejection
- **Visual Evidence:** Screenshot 1 (`New APK intake` form showing error `Upload filename must be a simple .apk name`).
- **Reproduced Scenario:** User attempted to upload an APK downloaded from browser/messaging app named `WEDDING INVITATION CARD (2).apk`.
- **Root Cause:**
  - File: `api/app/storage/apk.py`, function `receive_apk`.
  - The regular expression check `re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,127}\.apk", name, flags=re.IGNORECASE)` disallowed parentheses `()`, brackets `[]`, and certain valid file characters.
  - Browser downloads routinely append `(1).apk` or `(2).apk` to files when downloaded multiple times.
- **Severity:** HIGH (Blocks specimen intake for common real-world filenames).

---

## 2. User-Reported Bug B: "APK archive failed integrity validation" on Packed Malware
- **Visual Evidence:** Screenshot 2 (`New APK intake` form showing error `APK archive failed integrity validation`).
- **Reproduced Scenario:** User renamed the specimen to `wedding_card.apk` and re-attempted upload. The intake was rejected with integrity validation failure.
- **Root Cause:**
  - File: `api/app/storage/apk.py`, function `validate_archive`.
  - In lines 73–75:
    ```python
    with archive.open(entry) as member:
        while member.read(1024 * 1024):
            pass
    ```
  - Real-world Android malware specimens (such as Indian wedding card dropper scams packed with NP-Protect / Bangcle) use evasion techniques where the ZIP header compression method for certain entries is set to non-standard integer markers (e.g. `38076` for `AndroidManifest.xml`).
  - Python's standard `zipfile.ZipFile.open()` only supports compression types `0` (Stored) and `8` (Deflated). Calling `archive.open(entry)` on an entry with method `38076` raised `NotImplementedError: That compression method is not supported`.
  - Line 80 caught `RuntimeError` (`NotImplementedError` is a subclass of `RuntimeError`), and raised `Problem(422, "INVALID_APK", "APK archive failed integrity validation")`.
  - While Androguard's resilient parser handles this packed APK without issue, our zip-bomb guard in `validate_archive` caused a false-negative intake crash.
- **Severity:** CRITICAL (Blocks legitimate malware specimen intake for obfuscated/packed samples).

---

## 3. User-Reported Bug C: Missing PDF Option in "AI Reports & Risk" Dropdown
- **Visual Evidence:** Screenshot 3 (`AI Reports & Risk` tab showing Format select dropdown with only `HTML Report`, `Markdown`, `JSON`).
- **Reproduced Scenario:** User navigating the investigation workspace seeking to generate a PDF report found no PDF option in the dropdown.
- **Root Cause:**
  - File: `frontend/src/AIReportPanel.tsx`.
  - State: `const [reportFormat, setReportFormat] = useState<'html' | 'markdown' | 'json'>('html')`.
  - Select options only enumerated `html`, `markdown`, and `json`.
  - Furthermore, report cards in the historical list only rendered download buttons for `HTML`, `MD`, and `JSON`, and used `window.open()` which fails HTTP Bearer authentication.
- **Severity:** MEDIUM (UI feature gap and confusing UX flow).

---

## 4. User-Reported Bug D: "Failed to generate report: Valid Idempotency-Key required"
- **Visual Evidence:** Screenshot 4 (`Forensic Report Export & Verification` modal showing red error banner `Failed to generate report: Valid Idempotency-Key required`).
- **Reproduced Scenario:** User opened the top-right `Export Report (PDF)` button, selected `Executive` + `PDF`, and clicked `Generate PDF Report`.
- **Root Cause:**
  - File: `frontend/src/ReportExportModal.tsx` and `frontend/src/contracts.ts`.
  - Backend route `POST /api/v1/investigations/{id}/reports` in `api/app/intelligence/routes.py` line 249 strictly checks:
    ```python
    if not idempotency_key or len(idempotency_key) > 128:
        raise Problem(422, "IDEMPOTENCY_REQUIRED", "Valid Idempotency-Key required")
    ```
  - `ReportExportModal.tsx` invoked `apiPost()` from `contracts.ts`.
  - `contracts.ts:apiPost` sent header `'X-Request-ID': crypto.randomUUID()`, but omitted the `'Idempotency-Key'` header entirely.
  - The request was rejected with HTTP 422 `IDEMPOTENCY_REQUIRED`.
- **Severity:** HIGH (Completely breaks modal report export).

---

## 5. UI/UX Asset Gap: Logo Integration
- **Visual Evidence:** Project contained high-resolution `logo.png` at root (`2172x724` RGBA image with falcon shield and `GARUD-AI` title typography), but the UI displayed generic unicode text `◈ GARUD-AI`.
- **Requirement:** Integrate `logo.png` into navbar, landing, favicon, and generated PDF reports without redundant duplicate titles.

