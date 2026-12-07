# GARUD-AI

**AI-Powered Android Forensic & Malware Investigation Platform**

GARUD-AI is an end-to-end Android APK forensics, malware DNA fingerprinting, multi-agent threat attribution, and verifiable dossier generation platform spanning **Phases 00–12**, **Live Threat Intelligence Feeds**, **Self-Learning Threat Memory**, and the **Cybernetic Investigation UI**.

The approved roadmap and architecture blueprints live in [GARUD-AI-IMPLEMENTATION-PLAN/README.md](GARUD-AI-IMPLEMENTATION-PLAN/README.md) and [docs/FINAL_TRACEABILITY_MATRIX.md](docs/FINAL_TRACEABILITY_MATRIX.md).

---

## Quick Start (Turnkey Launch)

The fastest way to build, migrate, seed, and launch the full stack (PostgreSQL + pgvector, Redis, MinIO, FastAPI, Celery worker & beat, Nginx gateway, and React/Vite UI) is via the automated launcher scripts at the repository root:

- **Windows (PowerShell):**
  ```powershell
  .\run.ps1
  ```
- **Windows (Command Prompt):**
  ```bat
  run.bat
  ```
- **Git Bash / WSL / Linux / macOS:**
  ```bash
  ./run.sh
  ```

If `.env` does not exist yet, the launcher copies `.env.example` to `.env` automatically (for production deployments, replace all secret values with independent random secrets—`ARTIFACT_ENCRYPTION_KEY` must be base64 of 32 bytes and `JWT_SIGNING_KEY` must be at least 32 characters).

### Service Endpoints

- **Cybernetic Investigation UI (Vite Dev Proxy):** `http://localhost:5173`
- **Production Gateway & Nginx Proxy:** `http://localhost:4173`
- **MinIO Storage Console:** `http://localhost:9001`

### Manual Docker Compose & Investigator Bootstrap

```powershell
Copy-Item .env.example .env
docker compose --env-file .env -f infra/compose.yaml --profile core config --quiet
docker compose --env-file .env -f infra/compose.yaml --profile core up -d --build
docker compose --env-file .env -f infra/compose.yaml --profile core ps
```

To create an investigator account manually (password must be 12–256 characters via stdin):

```powershell
$secret = Read-Host 'New investigator password' -AsSecureString
$plain = [System.Net.NetworkCredential]::new('', $secret).Password
$plain | docker compose --env-file .env -f infra/compose.yaml exec -T api python -m api.app.auth.bootstrap investigator@example.com --stdin-password
Remove-Variable plain
```

Or run the idempotent default seeder (`scripts/seed_default_user.py`):

```powershell
Get-Content scripts\seed_default_user.py | docker compose --env-file .env -f infra/compose.yaml exec -T api python
```

---

## Automated Investigation Pipeline & Architecture

The `core` Compose profile runs **React/Vite**, **Nginx reverse proxy**, **FastAPI**, **Celery worker & beat**, **PostgreSQL 17 with pgvector**, **Redis**, and **MinIO** (with AES-256-GCM client-side encryption at rest).

Upon authenticated APK upload (`POST /api/v1/apks`), the worker orchestrates the following stages:

1. **Intake (`garud.intake`)** — Validates bounded ZIP archives (rejecting zip-slip, expansion bombs, and non-APK extensions), computes SHA-256/SHA-1/MD5, encrypts the specimen into MinIO quarantine, and creates separate case custody records.
2. **Dynamic Sandbox Agent (`garud.dynamic`)** — Executes sandbox lifecycle tracing, logcat/PCAP telemetry capture, and behavior/network observation recording. *(Note: On hosts without `/dev/kvm`, `RUNNER_ENABLED=false` disables the external Linux/KVM emulator gateway; see [Phase 04 setup](docs/phase-04-setup.md) and [Linux/KVM runner runbook](docs/runbooks/LINUX_KVM_RUNNER_SETUP.md) for bare-metal KVM deployment.)*
3. **Static Structure (`garud.static`)** — Extracts manifest metadata, declared/sensitive permissions, exported components, resources, and APK signing certificates.
4. **Code & Composition (`garud.code`)** — Runs bounded JADX and Apktool inspection, evasion heuristics, native library checks, and selective OSV vulnerability matching.
5. **Threat Enrichment & ATT&CK (`garud.enrich`)** — Extracts canonical IOCs, correlates against live/offline threat feeds (`MalwareBazaar`, `URLhaus`, `AbuseIPDB`, curated mobile malware baseline), and maps findings to **MITRE ATT&CK® Mobile v14.1**.
6. **Malware DNA & Threat Memory (`garud.dna`)** — Computes 64-dimensional L2-normalized Malware DNA vectors stored in pgvector (`HNSW`), caches exact SHA-256 analyses, and checks historical analyst-verified variants (`threat_memory_bank`).
7. **Multi-Agent AI Investigation (`garud.ai_investigation`)** — Executes a stateful multi-agent workflow (`Planner`, `Dynamic Analysis`, `Static Interpreter`, `Threat RAG Retrieval`, `Attribution & Campaign`, `Claim Validator`) grounded in 384-D pgvector RAG citations with prompt-injection defenses.
8. **Campaign Correlation & Explainable Risk (`garud.correlate`)** — Projects multi-entity infrastructure graphs, clusters multi-evidence campaigns, and calculates deterministic, evidence-cited risk scores (0–100) and verdicts (`benign`, `suspicious`, `malicious`, `inconclusive`).
9. **Forensic Dossier Generation (`garud.report`)** — Generates immutable executive and technical forensic reports in **PDF**, **HTML**, **Markdown**, and **JSON** with SHA-256 attestation.

---

## Implemented Phases & Capabilities

| Phase | Scope & Key Deliverables | Documentation |
|---|---|---|
| **00** | Contracts (34 JSON Draft 2020-12 schemas), OpenAPI specs, synthetic fixtures, threat model | [Phase 00 handoff](docs/phase-00-handoff.md) |
| **01** | Docker core stack, JWT auth & rate limiting, APK intake, MinIO AES-GCM storage, Celery outbox | [Phase 01 handoff](docs/phase-01-handoff.md) |
| **02** | Structural APK scanner (`AndroidManifest.xml`, permissions, components, resources, certs) | [Phase 02 handoff](docs/phase-02-handoff.md) |
| **03** | JADX/Apktool code scanner, evasion rules, native `.so` inspection, OSV library matching | [Phase 03 handoff](docs/phase-03-handoff.md) |
| **04** | Isolated Linux/KVM runner protocol, signed lease gateway, watchdog, runtime timeline | [Phase 04 handoff](docs/phase-04-handoff.md) |
| **05** | Digital Twin UI state graph exploration, sensitive redaction, screen guards, interaction replay | [Phase 05 handoff](docs/phase-05-handoff.md) |
| **06** | IOC extraction, MITRE ATT&CK Mobile v14.1 mapping, deterministic risk & multi-format reports | [Phase 06 handoff](docs/phase-06-handoff.md) |
| **07** | 64-D Malware DNA vectors (`pgvector` HNSW), similarity breakdown, SHA-256 cache, finding reviews | [Phase 07 handoff](docs/phase-07-handoff.md) |
| **08** | 384-D Cybersecurity RAG, multi-agent investigation orchestrator, interactive Q&A, prompt guards | [Phase 08 handoff](docs/phase-08-handoff.md) |
| **09** | Multi-entity graph projection, weighted campaign clustering, calibrated explainable risk engine | [Phase 09 handoff](docs/phase-09-handoff.md) |
| **10** | Append-only SHA-256 custody chain, export tamper verification, differential runs, coverage matrix | [Phase 10 handoff](docs/phase-10-handoff.md) |
| **11** | Cybernetic dark UI (`19` case subpanels), persistent watchlist, multi-APK comparison, PDF export | [Phase 11 handoff](docs/phase-11-handoff.md) |
| **12** | Production compose/TLS proxy overlays, SHA-256 DB backup/restore, security & benchmark suites | [Phase 12 handoff](docs/phase-12-handoff.md) |
| **Intel** | Live threat feeds (`MalwareBazaar`, `URLhaus`, `AbuseIPDB`, curated) & self-learning Threat Memory | [Threat Feeds handoff](docs/threat-intel-and-memory-handoff.md) |

- **Database Schema Head:** `0014_investigation_comparisons` (`db/migrations/versions/`).
- **Contracts & OpenAPI:** `contracts/schemas/` (34 schemas) and `contracts/openapi-phase01.json` through `contracts/openapi-phase10.json`.

---

## Local Checks & Testing

### Unit, Contract, Frontend & Security Checks

```powershell
# Python dependencies
python -m pip install -r api/requirements-dev.txt

# Offline unit, contract, risk, DNA, AI, comparison & prompt-injection suites
python -m pytest tests/test_contracts.py tests/test_mock_api.py tests/test_phase01_apk.py tests/test_phase02_static.py tests/test_phase03_code.py tests/test_phase04_runtime.py tests/test_phase05_digital_twin.py tests/test_phase06_intelligence.py tests/test_phase07_dna.py tests/test_phase08_ai.py tests/test_phase09_risk_and_campaigns.py tests/test_phase10_forensic_chain.py tests/test_phase11_comparison_and_reports.py tests/test_threat_feeds_and_memory.py tests/security/test_prompt_injection.py -q

# Frontend typecheck & production build
cd frontend
npm ci
npm run build
```

### Live Stack Integration, Security, Benchmark & Smoke Suites

With the Docker `core` stack (`4173`) and Vite dev UI (`5173`) running:

```powershell
# Full pytest suite (including live integration, security hardening, benchmarks & 5173 parity)
python -m pytest -q

# Phase & UI smoke scripts
python tests/phase01_smoke.py
python tests/phase05_smoke.py
python tests/phase06_smoke.py
python tests/phase11_smoke.py
python tests/threat_feeds_smoke.py
```

### Phase 00 Mock Preview

The standalone read-only Phase 00 preview remains available separately from real case data:

```powershell
docker compose --env-file .env -f infra/compose.yaml --profile preview up -d --build
```

Open `http://localhost:4174` and use `MOCK_BEARER_TOKEN` from `.env`. Do not submit real APKs to the preview.

---

## Production Deployment & Disaster Recovery

- **Production Overlay:** `infra/compose.prod.yaml` & `infra/proxy.prod.conf` (TLS 1.2/1.3, HSTS, CSP, rate limiting, resource ceilings, internal runner shielding). See [Production Deployment Runbook](docs/runbooks/PRODUCTION_DEPLOYMENT.md).
- **Backup & Restore:** SHA-256 verified PostgreSQL + pgvector backups via `scripts/backup_db.py` and `scripts/restore_db.py`. See [Backup and Restore Runbook](docs/runbooks/BACKUP_AND_RESTORE.md).
- **Demo Guide:** Step-by-step evaluator walkthrough in [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md).
