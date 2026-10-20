# GARUD-AI

Phase 02 adds an evidence-producing structural APK scanner to the authenticated Phase 01 intake pipeline. It decodes identity, manifest components, permissions, bounded resources, redacted indicators and APK signatures. Runtime behavior and malware verdicts remain later phases. The approved roadmap lives in [GARUD-AI-IMPLEMENTATION-PLAN/README.md](GARUD-AI-IMPLEMENTATION-PLAN/README.md).

## Phase 01–02 core

The `core` Compose profile runs React, a reverse proxy, FastAPI, Celery worker and beat, PostgreSQL with pgvector, Redis, and MinIO. APKs are validated as bounded ZIP archives, encrypted before quarantine storage, identified by SHA-256, and attached to separate case custody records. The worker writes versioned intake and static evidence. Overall coverage remains `partial` until later dynamic phases. APK content is never executed.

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

Open `http://localhost:4173`. Sign in, upload an authorized APK, and follow intake plus static progress. Existing Phase 01 cases offer a **Run static scan** action. The encrypted object store and database use persistent Docker volumes. Run `python tests/phase01_smoke.py` for the intake regression and `python tests/phase02_smoke.py path/to/authorized.apk` for structural analysis. The local APK remains ignored by Git. See [Phase 02 handoff](docs/phase-02-handoff.md) for tested results and limitations.

## Phase 0 contents

- `contracts/schemas/`: JSON Schema 2020-12 records, version `1.0.0`.
- `contracts/openapi-phase01.json`: generated and validated real API routes; `contracts/openapi.yaml` retains the Phase 00 preview contract.
- `contracts/openapi-phase02.json`: generated and validated static analysis routes; earlier contract snapshots remain available.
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
