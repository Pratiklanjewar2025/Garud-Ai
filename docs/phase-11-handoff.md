# GARUD-AI — Phase 11 Handoff: Premium Investigation UI, Multi-APK Comparison & Forensic Reports

**Phase Status:** COMPLETED & VERIFIED  
**Current Phase:** Phase 11 — Premium Investigation UI, Multi-APK Comparison, and Forensic Reports  
**Database Table Added:** `investigation_comparisons` (Migration `0014_investigation_comparisons`)  
**Database Constraints Altered:** `investigation_reports` check constraint `ck_report_format` updated to `CHECK (format IN ('json', 'html', 'markdown', 'pdf'))`  
**JSON Schemas Created / Updated:** `contracts/schemas/InvestigationComparison.json` (Draft 2020-12), `contracts/schemas/InvestigationReport.json` (format enum extended with `"pdf"`)  
**OpenAPI Endpoints Delivered:** `POST /api/v1/comparisons`, `GET /api/v1/comparisons/{id}`, `GET /api/v1/reports/{id}/download`, cursor & search filters on `GET /api/v1/investigations`  
**Host Environment Limitation:** Windows 11 host without `/dev/kvm`; `RUNNER_ENABLED=false` strictly preserved across all enclaves and tests. Live Threat Feeds and Expanded Threat Memory preserved.

---

## 1. Overview & Objectives Achieved

Phase 11 implements the complete forensic investigation workspace for GARUD-AI, bridging multi-specimen intelligence analysis, verifiable legal-grade report generation, and a high-density cybersecurity user experience:

### A. Multi-APK Side-by-Side Comparison Engine
- **Module:** `analysis/comparison/engine.py` & `api/app/comparison/routes.py`
- **64-Dimensional Malware DNA Cosine Similarity:**
  $$\text{Cosine Similarity} = \frac{\mathbf{u} \cdot \mathbf{v}}{\|\mathbf{u}\|_2 \|\mathbf{v}\|_2}$$
  Classifies specimen proximity into discrete tiers:
  - $\ge 0.95$: Direct Variant / Re-compiled Specimen
  - $\ge 0.80$: Strong Family Resemblance
  - $\ge 0.60$: Moderate Structural Overlap
  - $< 0.60$: Distinct Specimen Archetype
- **Comprehensive Delta Computations:**
  - **Permissions Diff:** Categorizes permissions into `added`, `removed`, and `common`, flagging newly introduced dangerous permissions (e.g. `SEND_SMS`, `SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE`).
  - **Components Diff:** Detailed differential breakdown of Activities, Services, Receivers, and Providers.
  - **Code & Evasion Heuristics Diff:** Analyzes shifts in DEX count, native libraries (`.so`), packer signatures, anti-emulation evasion techniques, and root detection mechanisms.
  - **Threat Intelligence & IOCs Diff:** Compares extracted network endpoints, C2 domains, and matching indicators from live threat feeds (MalwareBazaar, URLhaus, AbuseIPDB).
  - **Explainable Risk Shift:** Computes absolute and relative changes in composite risk scores and severity classifications.
  - **MITRE ATT&CK Overlap:** Calculates tactic and technique intersections and identifies newly introduced adversary capabilities.
  - **Automated Forensic Narrative:** Synthesizes an executive comparison summary outlining evolutionary shifts between specimen builds.
- **Strict Multi-Tenant Isolation:** Enforces that comparisons can only be initiated between investigations owned by the authenticated tenant, returning `404 Not Found` for foreign or mismatched investigations.

### B. Server-Side Verifiable Forensic PDF & Multi-Format Exporter
- **Module:** `report/build.py` & `api/app/intelligence/routes.py`
- **Legal-Grade ReportLab PDF Engine:**
  - Professional cybersecurity document layout: dark header palette (`#030a16`, `#0f172a`, `#22d3ee`), metadata matrix, calculated risk score gauge with severity badges, and structured tabular breakdowns.
  - Includes MITRE ATT&CK Mobile matrix, extracted Indicators of Compromise, and explicit scope/limitations disclosures (`RUNNER_ENABLED=false` environmental caveats).
  - **Cryptographic Attestation Block:** Automatically computes an immutable SHA-256 digest of the entire report payload and appends non-repudiation signing authority metadata.
- **Pure-Python PDF Fallback:** Includes a standalone, dependency-free minimal PDF-1.4 generation engine guaranteeing reliable document output even in zero-dependency recovery environments.
- **Multi-Format Export & Binary Download:**
  - Supports `pdf`, `html`, `markdown`, and `json` formats via unified download endpoints:
    - `GET /api/v1/reports/{report_id}/download`
    - `GET /api/v1/investigations/{investigation_id}/reports/{report_id}/download`
  - Streams binary payloads with appropriate MIME types (`application/pdf`, `text/html`, `text/markdown`, `application/json`) and `Content-Disposition` attachment headers.

### C. Investigation History, Cursor Pagination & Live Search
- **Module:** `api/app/investigations/routes.py`
- Enriched `GET /api/v1/investigations` with:
  - Keyset cursor pagination (`cursor=<iso8601>`, `limit=1..100`).
  - Multi-field substring search (`search=<query>`) spanning case titles, sample SHA-256 digests, Android package names, and application display labels.
  - Status filter (`status=completed|partial|failed|reported`).
  - Case filter (`case_id=<uuid>`).
  - Enriched response fields: `sample_sha256`, `sample_size_bytes`, `case_title`, `package_name`, `version_name`, and `label`.

### D. Dark Cybersecurity Investigation UI
- **Design Tokens (`frontend/src/design/tokens.css`):**
  - High-density dark cybersecurity palette with neon cyan accents (`#22d3ee`), emerald indicators (`#10b981`), amber warnings (`#f59e0b`), and crimson alerts (`#ef4444`).
  - High-contrast accessible focus rings (`outline: 2px solid var(--agy-accent)`).
  - Native reduced-motion support (`@media (prefers-reduced-motion: reduce)`).
- **Command Search Palette (`frontend/src/CommandPalette.tsx`):**
  - Universal `Ctrl+K` / `Cmd+K` keyboard shortcut trigger.
  - Real-time case search, tab switching shortcuts, and instant action triggers (Run Static Scan, Run Multi-Agent RAG, Export Forensic Report, Compare APKs).
- **Multi-APK Comparison Panel (`frontend/src/ComparisonPanel.tsx`):**
  - Dual specimen selectors with specimen metadata cards.
  - Interactive 64-D DNA similarity radar badge with similarity tier indicators.
  - Side-by-side risk score shift display with absolute delta badge.
  - Categorized permissions delta table (`added`, `removed`, `common`).
  - Android components differential view (Activities, Services, Receivers).
  - Code heuristics, evasion techniques, and ATT&CK capability overlap.
- **Forensic Report Export Modal (`frontend/src/ReportExportModal.tsx`):**
  - Report type toggle: Executive Dossier vs. Technical Forensic Report.
  - Format selector: PDF, HTML, Markdown, JSON.
  - Law enforcement redaction mode toggle for unverified telemetry.
  - Direct binary download initiation.
- **Top Navigation Bar Quick Actions (`frontend/src/core.tsx`):**
  - "Compare APKs" and "Export Dossier" quick action buttons.
  - Dedicated "Specimen Comparison" navigation tab.
  - Responsive design verified across 1440px desktop and 390px mobile viewports with zero horizontal overflow.

---

## 2. API Endpoints Delivered

| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `POST` | `/api/v1/comparisons` | Investigator (Bearer) | Computes side-by-side delta between two owned investigations |
| `GET` | `/api/v1/comparisons/{id}` | Investigator (Bearer) | Retrieves persisted APK comparison record |
| `GET` | `/api/v1/reports/{id}/download` | Investigator (Bearer) | Binary streaming download of report (PDF, HTML, MD, JSON) |
| `GET` | `/api/v1/investigations/{inv_id}/reports/{id}/download` | Investigator (Bearer) | Investigation-scoped binary report download |
| `GET` | `/api/v1/investigations` | Investigator (Bearer) | Cursor-paginated investigation listing with search and status filters |

---

## 3. Database Schema Changes (`0014_investigation_comparisons.py`)

1. **`investigation_comparisons`**:
   - `id`: UUID Primary Key
   - `base_investigation_id`: Foreign key to `investigations(id)` ON DELETE CASCADE
   - `target_investigation_id`: Foreign key to `investigations(id)` ON DELETE CASCADE
   - `comparison_profile`: String (default `'standard'`)
   - `dna_similarity`: Double precision cosine similarity score
   - `permissions_diff`: JSONB storing added, removed, common, and dangerous permissions
   - `components_diff`: JSONB storing differential counts and lists for components
   - `code_heuristics_diff`: JSONB storing dex counts, native libs, and evasion shifts
   - `risk_assessment_diff`: JSONB storing base/target scores, delta, and severity shifts
   - `threat_intel_diff`: JSONB storing IOC shifts and feed indicator overlaps
   - `mitre_attack_diff`: JSONB storing tactics/techniques common and novel lists
   - `comparison_summary`: JSONB storing high-level narrative summary
   - `created_at`: Timestamp with time zone (default `now()`)
2. **`investigation_reports` check constraint update**:
   - Dropped legacy constraint `ck_report_format` (`json`, `html`, `markdown`).
   - Added updated constraint `ck_report_format` (`json`, `html`, `markdown`, `pdf`).

---

## 4. Verification Summary

- **Unit Tests:** `tests/test_phase11_comparison_and_reports.py` — **4/4 passed (100%)**
- **Integration Smoke Test:** `tests/phase11_smoke.py` — **All 8 sections passed (100% PASS)**
- **Playwright UI Smoke Test:** `tests/phase11_ui_smoke.py` — **Passed (100% PASS)**
  - Desktop comparison screenshot: `docs/screenshots/phase11-desktop-comparison.png`
  - Mobile responsive screenshot: `docs/screenshots/phase11-mobile.png`
- **Regression Tests:**
  - Live Threat Feeds & Threat Memory Smoke: `tests/threat_feeds_smoke.py` — **Passed (100%)**
  - Phase 01 Core Pipeline Smoke: `tests/phase01_smoke.py` — **Passed (100%)**
  - Phase 10 Forensic Chain UI Smoke: `tests/phase10_ui_smoke.py` — **Passed (100%)**
- **Web Production Build:** `npm run build` — **Zero TypeScript or Vite build errors**.

