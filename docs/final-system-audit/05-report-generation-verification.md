# GARUD-AI Forensic Report Generation Verification
**Reference:** Multi-Format Forensic Dossier Pipeline  
**Date:** 2026-10-23  

---

## 1. Overview & Pipeline Flow
The GARUD-AI report generation engine synthesizes static structural decompilation, dangerous permissions, code inspection hits, MITRE ATT&CK Mobile techniques, live threat feed indicators, and pgvector Malware DNA similarities into an immutable, evidence-grounded forensic report.

```
[ User Request (Format: PDF/HTML/MD/JSON) ]
                   │
                   ▼
[ POST /api/v1/investigations/{id}/reports ]
         │ (Requires Idempotency-Key)
         ▼
[ Gather Findings + Static + ATT&CK + Feeds ]
         │
         ▼
[ Calculate Deterministic Risk Score (0–100) ]
         │
         ▼
[ Build Artifact (ReportLab Platypus / Jinja2 / JSON) ]
         │
         ├─► Upload Encrypted Artifact to MinIO (S3)
         ├─► Save Record in PostgreSQL (`investigation_reports`)
         └─► Return Report View with Score & Findings
                   │
                   ▼
[ GET /api/v1/reports/{id}/download?format=pdf ]
         │ (Requires JWT Bearer Auth)
         ▼
[ Immutable Binary / Text Stream Response ]
```

---

## 2. Format Capabilities Matrix

| Format | Content-Type | Generator Engine | Primary Purpose | Test Verification |
|---|---|---|---|---|
| **PDF** | `application/pdf` | ReportLab Platypus (`report/build.py`) + Embedded Logo + Fallback | Publication-grade forensic dossier for law enforcement, regulators, and leadership. | Verified 805,558 bytes; `%PDF-1.4` valid header |
| **HTML** | `text/html` | Standalone styled HTML template with inline cyber styling | Interactive offline investigator review with collapsible findings. | Verified clean markup & inline styling |
| **Markdown** | `text/markdown` | GitHub Flavored Markdown builder | Analyst notes, Jira/GitHub ticket integration, SOC handoff. | Verified clean markdown tables & headers |
| **JSON** | `application/json` | Pydantic RFC-8259 structured output | Automated SIEM ingestion, SOAR integration, API consumption. | Verified valid JSON with full evidence locators |

---

## 3. Idempotency Key Handling
- **Header:** `Idempotency-Key` (UUIDv4)
- **Validation:**
  - Route: `api/app/intelligence/routes.py:249`
  - Rejects missing or oversized (>128 char) keys with HTTP 422 `IDEMPOTENCY_REQUIRED`.
  - Frontend `apiPost` in `frontend/src/contracts.ts` automatically attaches fresh `crypto.randomUUID()` keys for every POST operation.
  - Repeating a request with the same idempotency key returns the previously generated report without creating duplicate database rows or MinIO objects.

---

## 4. Live Verification Output
Execution of live end-to-end report generation test against the running Docker stack:
- Specimen: `WEDDING INVITATION CARD (2).apk` (SHA-256: `44467e70...`)
- Report ID: `43e2bf97-8a74-4a90-aa9e-e722343d9b34`
- Generated Format: `pdf`
- Download HTTP Status: `200 OK`
- Download Content-Type: `application/pdf`
- Byte Size: `805,558 bytes`
- Verification Result: **PASS**

