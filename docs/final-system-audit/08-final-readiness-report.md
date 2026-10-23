# GARUD-AI Final System Readiness & Operational Release Report
**Release Version:** GARUD-AI v1.0.0-PROD (Phases 00–12 Fully Audited)  
**Security Status:** PRODUCTION READY (with Documented Host Boundaries)  
**Date:** 2026-10-23  

---

## 1. Executive Summary
GARUD-AI is an autonomous mobile malware investigation and digital forensics platform designed for enterprise security operations centers (SOC), incident response teams, and cyber defense agencies. 

Following a comprehensive master engineering audit and bug remediation pass:
- All four user-reported defects (filename validation, archive integrity on packed droppers, format dropdown selection, and idempotency key enforcement) have been resolved and verified on live infrastructure.
- The platform’s brand identity (`logo.png`) has been seamlessly integrated into the navigation topbar, favicon, and generated forensic PDF dossiers.
- The end-to-end multi-agent pipeline—spanning inert APK intake, JADX decompilation, MITRE ATT&CK Mobile mapping, live threat feeds (MalwareBazaar, URLhaus, AbuseIPDB), 64-dimensional pgvector Malware DNA, deterministic threat scoring, and publication-grade PDF reporting—is operating with 100% test pass rate.

---

## 2. System Architecture & Container Topology

| Service Name | Docker Container | Port | Role & Technology |
|---|---|---|---|
| **proxy** | `infra-proxy-1` | `127.0.0.1:4173` | Nginx reverse proxy with security headers & caching |
| **web** | `infra-web-1` | Internal: `8080` | React 19 + TypeScript + Vite static frontend |
| **api** | `infra-api-1` | Internal: `8000` | FastAPI core orchestration & REST endpoints |
| **worker** | `infra-worker-1` | Internal | Celery worker (static analysis, JADX, AI, feeds) |
| **beat** | `infra-beat-1` | Internal | Celery Beat periodic scheduler (threat feed sync) |
| **postgres** | `infra-postgres-1` | Internal: `5432` | PostgreSQL 17 with `pgvector` extension |
| **redis** | `infra-redis-1` | Internal: `6379` | Redis 7.4.5 (rate limiting, broker, result backend) |
| **minio** | `infra-minio-1` | Internal: `9000/9001` | S3-compatible encrypted artifact & specimen storage |

---

## 3. Production Boundaries & Documented Limitations

1. **Dynamic Sandbox Runner (Host Windows 11 Boundary):**
   - The Linux KVM QEMU/Frida Android runner requires bare-metal Linux hardware virtualization (`/dev/kvm`).
   - Under Windows 11 with Docker Desktop WSL2, `RUNNER_ENABLED=false` is strictly preserved.
   - The platform operates in fail-closed static and threat-intelligence mode. Generated reports explicitly document unobserved runtime telemetry rather than issuing false benign verdicts.
2. **Local LLM Integration (Ollama):**
   - When the optional `ai` Docker profile with Ollama is offline or unprovisioned, the platform automatically switches to `deterministic_reasoner/1.0`.
   - All generated hypotheses are strictly grounded in verified static finding IDs.
3. **Sensitive Source Export:**
   - Raw decompiled source code files and Android manifests require a minimum 8-character justification string (`X-Sensitive-Export-Reason`), which is permanently recorded in the cryptographic audit ledger.

---

## 4. Operator Runbook

### Quick Start
```bash
# 1. Start core stack
docker compose --env-file .env -f infra/compose.yaml up -d

# 2. Bootstrap an analyst account
docker compose --env-file .env -f infra/compose.yaml exec -T api python -m api.app.auth.bootstrap analyst@example.com --stdin-password
# (Enter password: YourSecurePassword123!)

# 3. Access Platform
# Open browser at: http://127.0.0.1:4173
```

### Forensic Report Export Flow
1. Navigate to an investigation case.
2. Either click the top-right **"Export Report (PDF)"** button or select the **"AI Reports & Risk"** tab.
3. Choose **Executive Summary** or **Technical Deep-Dive**.
4. Select **PDF Forensic Dossier** (or HTML / Markdown / JSON).
5. Click **"Generate PDF Report"** or **"Generate Forensic Report"**.
6. Click **PDF** to download the signed, cryptographic dossier with embedded branding.

