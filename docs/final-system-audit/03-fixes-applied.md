# GARUD-AI Applied Fixes & Architectural Enhancements
**Reference:** System Stabilization & Bug Remediation  
**Date:** 2026-10-23  

---

## 1. APK Upload Intake Resilience Fixes
**File:** `api/app/storage/apk.py`
- **Filename Sanitization & Regular Expression:**
  - Updated `receive_apk` to accept alphanumeric characters, dots, underscores, spaces, hyphens, parentheses, and brackets:
    ```python
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ \(\)\[\]\-]{0,127}\.apk", name, flags=re.IGNORECASE) or ".." in name or "/" in name or "\\" in name:
        raise Problem(422, "INVALID_FILENAME", "Upload filename must be a simple .apk name")
    ```
  - Preserved strict rejection of directory traversal (`..`), slashes, and null bytes.
- **Obfuscated / Packed Archive Intake Protection:**
  - Updated `validate_archive` to conditionally decompress stream bytes only for standard compression algorithms (`ZIP_STORED` and `ZIP_DEFLATED`):
    ```python
    if entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        with archive.open(entry) as member:
            while member.read(1024 * 1024):
                pass
    ```
  - Allows malware droppers and protected samples (e.g. NP-Protect / Bangcle packed APKs) with non-standard compression markers to proceed safely to Androguard and decompiler inspection without crashing Python's `zipfile` reader.

---

## 2. API Contract & Idempotency Key Unification
**File:** `frontend/src/contracts.ts`
- **Updated `apiPost` Helper:**
  - Added default generation of `'Idempotency-Key': crypto.randomUUID()` alongside `'X-Request-ID'`:
    ```typescript
    export async function apiPost<T, R>(path: string, token: string, body?: T, headers?: Record<string, string>): Promise<R> {
      const reqId = crypto.randomUUID();
      const response = await fetch(path, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          'X-Request-ID': reqId,
          'Idempotency-Key': reqId,
          ...headers,
        },
        body: body ? JSON.stringify(body) : undefined,
      });
    ```
  - Resolves `Valid Idempotency-Key required` error across `ReportExportModal.tsx` and all future frontend POST actions.

---

## 3. UI/UX "AI Reports & Risk" Panel Unification
**File:** `frontend/src/AIReportPanel.tsx`
- **Added PDF Format Option:**
  - Added `<option value="pdf">PDF Forensic Dossier</option>` to the scope/format selector dropdown.
  - Updated TypeScript prop signature and component state:
    ```typescript
    onGenerateReport: (reportType: 'executive' | 'technical', format: 'html' | 'markdown' | 'json' | 'pdf') => void;
    const [reportFormat, setReportFormat] = useState<'html' | 'markdown' | 'json' | 'pdf'>('pdf');
    ```
- **Authenticated Binary Downloads:**
  - Replaced unauthenticated `window.open()` with authenticated `fetch()` with `Authorization: Bearer ${token}` header and Blob object URL creation.
  - Added dedicated `.download-btn.pdf` action button to each report card in the historical dossier grid.

---

## 4. Frontend Application Integration
**File:** `frontend/src/core.tsx` & `frontend/src/core.css`
- **Updated `generateReport` Handler:**
  - Accepts `'pdf'` format in `generateReport()`, calling `/api/v1/investigations/{id}/reports` with `crypto.randomUUID()` idempotency key.
- **Brand Logo & Favicon Integration:**
  - Imported `garudLogo from './assets/logo.png'`.
  - Replaced text-only header with stylized `<img src={garudLogo} alt="GARUD-AI" className="brand-logo" />`.
  - Added CSS rule `.brand-logo { height: 42px; width: auto; max-width: 190px; object-fit: contain; }` with responsive scaling for mobile viewports.
  - Added cropped shield favicon to `frontend/public/favicon.png` and `favicon.ico`, linked in `frontend/index.html`.
  - Configured Vite build system with `vite-env.d.ts` module declarations for static image assets.

---

## 5. ReportLab PDF Generation Branding
**File:** `report/build.py`
- Added `_find_logo_path()` discovery searching `report/assets/logo.png` and workspace root.
- Integrated `reportlab.platypus.Image` (`RLImage`) in a 2-column header table side-by-side with dossier metadata, eliminating text redundancy and ensuring crisp, publication-grade styling.

