# Phase 0 verification record

Date: 2026-10-20 (Asia/Kolkata). Environment: Windows host, Docker Desktop Linux engine, Python 3.13, Node 22, Docker 29.8.2 / Compose 5.5.1. All fixture data is synthetic.

## Checks run

- `python -m pytest -q`: 17 passed; schema acceptance/rejection, provenance/hash, state transitions, mock authorization/redaction. The host's pre-existing `requests` dependency emits one unrelated warning; container logs have no such warning.
- OpenAPI 3.1: validated with `openapi-spec-validator` through the test suite.
- `python -m alembic -c db/alembic.ini upgrade head --sql`: generated initial PostgreSQL migration SQL offline. The migration has not been applied to a live database; that belongs to Phase 1.
- `npm run build`: TypeScript check and Vite production build.
- `npm audit --audit-level=high`: zero reported vulnerabilities after moving Vite to 7.3.7. This is a dependency audit, not a whole-system security test.
- `docker compose --env-file .env -f infra/compose.yaml --profile core config --quiet`: valid.
- `docker compose --env-file .env -f infra/compose.yaml --profile core up -d --build`: two images build and both services start; mock API health is healthy.
- Container HTTP smoke through `http://127.0.0.1:4173`: web serves HTML; unauthorized read returns 401; authorized synthetic case, finding and evidence return 200; finding evidence ID resolves; API hides object key. Nominal logs contain no stack trace.
- Headless Chrome browser smoke: entered the local preview token, loaded the case, opened the finding and inspected its SHA-256 evidence. [Preview screenshot](artifacts/phase-00-preview.png) was captured at 1440×900.
- Headless Chrome at 390px width: a hostile HTML string injected into a finding title remained inert text and caused no horizontal overflow.

## Observed setup issue

The first Compose run collided with a local Uvicorn process on port 8000 used for an earlier HTTP check. After stopping that process, Compose started cleanly. If port 8000 is occupied, stop the local process or change only the loopback mock API port mapping.

## Scope limits

There is no APK file, upload, analysis worker, PostgreSQL instance, MinIO instance, or dynamic runner in Phase 0. The hand-authored manifest reference is a contract fixture; no real APK smoke test or database migration apply has been claimed. Phase 1 adds real authentication, intake, storage, queue, and a licensed/authorized APK fixture smoke test.
