# GARUD-AI

Phase 0 contract and fixture workspace. This is a **synthetic preview**, not an APK scanner or production authentication service. The approved roadmap lives in [GARUD-AI-IMPLEMENTATION-PLAN/README.md](GARUD-AI-IMPLEMENTATION-PLAN/README.md).

## Phase 0 contents

- `contracts/schemas/`: JSON Schema 2020-12 records, version `1.0.0`.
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

For the mock preview, copy `infra/env.example` to `.env` and replace `MOCK_BEARER_TOKEN` with a random local token. Run `docker compose --env-file .env -f infra/compose.yaml --profile core up -d --build` when Docker Desktop's Linux engine is available. Open `http://localhost:4173`, enter that token, and load the synthetic case. The mock API is at `http://localhost:8000`; no upload, scanning, storage, or report generation is active in Phase 0. `docker compose --env-file .env -f infra/compose.yaml --profile core config --quiet` validates configuration without starting the engine.

Do not use the mock token as a real investigator credential. Do not submit real APKs to this preview. Phase 1 replaces the fixture API with authenticated intake, durable storage, a queue, and a real Compose core.
