# GARUD-AI

Phases 01–03 provide authenticated APK intake, structural and code analysis. Phase 04 adds an isolated Android runner protocol, runtime evidence storage and investigation UI. The runner is disabled until a separate Linux/KVM host and restricted network pass verification; this Windows/WSL workspace has no `/dev/kvm`. Runtime behavior has **not** been observed here. The approved roadmap lives in [GARUD-AI-IMPLEMENTATION-PLAN/README.md](GARUD-AI-IMPLEMENTATION-PLAN/README.md).

## Phase 01–03 core

The `core` Compose profile runs React, a reverse proxy, FastAPI, Celery worker and beat, PostgreSQL with pgvector, Redis, and MinIO. APKs are validated as bounded ZIP archives, encrypted before quarantine storage, identified by SHA-256, and attached to separate case custody records. The worker writes versioned intake, structural and code evidence. The nonprivileged code worker runs pinned JADX and Apktool with time, memory and temporary disk budgets; it never installs or executes an APK. Overall coverage remains `partial` until later dynamic phases.

Copy `infra/env.example` to `.env` at the repository root and replace every `replace-` value with independent random secrets. `ARTIFACT_ENCRYPTION_KEY` must be base64 of exactly 32 random bytes; `JWT_SIGNING_KEY` must be at least 32 characters. Keep `.env` private. Then run:

```powershell
docker compose --env-file .env -f infra/compose.yaml --profile core config --quiet
docker compose --env-file .env -f infra/compose.yaml --profile core up -d --build
docker compose --env-file .env -f infra/compose.yaml --profile core ps
```

Create each investigator explicitly. The command reads a password from standard input and requires 12–256 characters; use a private input method rather than putting a password in the command line. For example, in PowerShell:

```powershell
$secret = Read-Host 'New investigator password' -AsSecureString
$plain = [System.Net.NetworkCredential]::new('', $secret).Password
$plain | docker compose --env-file .env -f infra/compose.yaml exec -T api python -m api.app.auth.bootstrap investigator@example.com --stdin-password
Remove-Variable plain
```

Open `http://localhost:4173`. Sign in, upload an authorized APK, and follow intake, structural and code progress. Existing Phase 01 or 02 cases offer **Run static scan** or **Run code scan** when eligible. The encrypted object store and database use persistent Docker volumes. Run `python tests/phase01_smoke.py` for intake, `python tests/phase02_smoke.py path/to/authorized.apk` for structure and `python tests/phase03_smoke.py path/to/authorized.apk` for code inspection. The local APK remains ignored by Git. The built-in OSV snapshot is deliberately selective; a missing match is never a clean verdict. No new API key or model is required. See [Phase 03 handoff](docs/phase-03-handoff.md) for verification and limitations.

## Phase 0 contents

- `contracts/schemas/`: JSON Schema 2020-12 records, version `1.0.0`.
- `contracts/openapi-phase01.json`: generated and validated real API routes; `contracts/openapi.yaml` retains the Phase 00 preview contract.
- `contracts/openapi-phase02.json`: generated and validated static analysis routes; earlier contract snapshots remain available.
- `contracts/openapi-phase03.json`: generated and validated code analysis routes; earlier snapshots remain available.
- `contracts/openapi-phase04.json`: generated and validated isolated-runner and timeline routes.
- `contracts/openapi.yaml`: mock read interface and Phase 1 endpoint contracts.
- `api/mock_app.py`: read-only FastAPI fixture server with an environment-supplied preview token.
- `frontend/`: typed React investigation preview backed by the mock API.
- `tests/fixtures/`: synthetic case, manifest reference, evidence and failure cases. No executable APK is included.
- `db/migrations/`: initial core metadata migration contract for Phase 1.
- `docs/adr/` and `docs/threat-model.md`: decisions and trust boundaries.

## Local checks

```powershell
python -m pip install -r api/requirements-dev.txt
python -m pytest -q
cd frontend
npm ci
npm run build
```

The Phase 00 mock remains available with `docker compose --env-file .env -f infra/compose.yaml --profile preview up -d --build`. Open `http://localhost:4174`, enter `MOCK_BEARER_TOKEN`, and load the synthetic case. The preview is separate from real case data.

Do not use the mock token as a real investigator credential. Do not submit real APKs to the preview.

## Phase 04 status and setup

The Runtime tab reports `unsupported` when the isolated runner is not configured and never invents observations. `python tests/phase04_smoke.py` verifies that fallback and owner isolation; `python tests/phase04_ui_smoke.py` checks the browser layout. The external signed RPC test and its limitations are recorded in [Phase 04 verification](docs/phase-04-verification.md). Real Android execution requires the separate host, KVM, network namespace, sinkhole, mTLS gateway and operator checks in [Phase 04 setup](docs/phase-04-setup.md). Leave `RUNNER_ENABLED=false` until those steps are complete.

## Phase 05 Digital Twin UI exploration and controlled replay

Phase 05 establishes deterministic UI state normalization, model-guided navigation graph synthesis, sensitive value redaction (`[REDACTED]`), security screen guards, and reproducible interaction trace replay.

- Interactive **Digital Twin** tab in the investigation workspace (`State Graph`, `Interaction Replay`, `Accessible View`).
- Celery task `garud.explore` persists normalized states and action transitions to PostgreSQL (`0007_digital_twin`) and encrypted JSON graph artifacts to MinIO.
- OpenAPI specification: `contracts/openapi-phase05.json`.
- Automated smoke tests: `python tests/phase05_smoke.py` and `python tests/phase05_ui_smoke.py`.
- Documentation: [Phase 05 handoff](docs/phase-05-handoff.md) and [Phase 05 verification](docs/phase-05-verification.md).

## Phase 06 AI Reasoning, MITRE ATT&CK Mapping & Automated Reporting

Phase 06 establishes evidence-grounded AI reasoning, curated threat intelligence correlation, adversary technique mapping against the MITRE ATT&CK® Mobile matrix (v14.1), and multi-format forensic reporting.

- Interactive **Threat Intel & ATT&CK** tab: adversary matrix grouped by tactics, technique inspection drawer citing verified findings, and searchable IOC forensics table.
- Interactive **AI Reports & Risk** tab: deterministic risk score gauge (0–100), AI reasoning summary, hypotheses with citations, containment recommendations, and report downloader.
- Multi-format forensic report generator supporting Executive and Technical reports in print-ready HTML, Markdown, and JSON.
- Versioned JSON schemas: `contracts/schemas/MITREAttack.json` and `contracts/schemas/InvestigationReport.json`.
- Database migration: `db/migrations/versions/0008_intelligence_and_reports.py (head)`.
- OpenAPI specification: `contracts/openapi-phase06.json`.
- Automated smoke tests: `python tests/phase06_smoke.py` and `python tests/phase06_ui_smoke.py`.
- Documentation: [Phase 06 handoff](docs/phase-06-handoff.md) and [Phase 06 verification](docs/phase-06-verification.md).
