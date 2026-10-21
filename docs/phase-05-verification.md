# Phase 05 verification — 2026-10-21

## 1. Passed on Windows/Docker Desktop Workspace

- **Unit & Contract Tests (`python -m pytest -q`):**
  - **70 passed**, 0 failures.
  - 15 Draft 2020-12 JSON Schema contracts validated.
  - `contracts/openapi-phase05.json` snapshot verified with 34 active paths.
  - Deterministic state hashing, sensitive field redaction, guard detection, budget limits, path continuity, and deviation detection verified.

- **Frontend Production Build & Browser UI Smoke:**
  - `npm --prefix frontend run build`: Zero TypeScript or Vite errors. Bundled in 8.79s (`dist/index.html`, `dist/assets/index-DcjRMT4t.css`, `dist/assets/index-D30VzXnV.js`).
  - `python tests/phase05_ui_smoke.py`: Automated Playwright Chromium/Edge browser verification passed:
    - User sign-in and APK intake.
    - Navigation to "Digital Twin" tab.
    - Display of APK Digital Twin banner, screen metrics, and coverage badges.
    - Sub-tab switching between "State Graph", "Interaction Replay", and "Accessible View".
    - Responsive mobile layout check at 390px (no horizontal overflow).
    - Screenshots captured:
      - [Desktop State Graph](screenshots/phase05-digital-twin-desktop.png)
      - [Mobile Responsive Layout](screenshots/phase05-digital-twin-mobile.png)

- **Docker Core Services & Health:**
  - Rebuilt and verified `infra-api`, `infra-worker`, `infra-web`, `infra-proxy`, and `infra-migrate`.
  - All core services healthy and running: PostgreSQL, Redis, MinIO, API, Worker, Beat, Web, and Proxy.
  - Celery worker successfully registered `garud.explore`.

- **Database Migrations:**
  - Migration `0007_digital_twin` applied to live PostgreSQL: `0007_digital_twin (head)`.
  - Tables `ui_explorations`, `ui_states`, and `ui_transitions` verified.

- **Phase 05 Integration Smoke (`python tests/phase05_smoke.py`):**
  - Anonymous access denied (HTTP 401) on exploration, UI graph, and replay endpoints.
  - Cross-tenant isolation verified (HTTP 404).
  - UI exploration queued via `POST /api/v1/investigations/{id}/explorations` (HTTP 202).
  - Background Celery worker completed exploration task within budget.
  - Validated UIGraph JSON payload against Draft 2020-12 schema `contracts/schemas/UIGraph.json`.
  - Verified state hash, semantic role classification (`main_dashboard`), and sensitive redaction.
  - Verified replay trace retrieval via `GET /api/v1/investigations/{id}/replay/{run_id}`.

- **Phase 00–04 Regressions:**
  - `tests/phase01_smoke.py`: **PASSED** (intake, auth, encryption, idempotency).
  - `tests/phase02_smoke.py`: **PASSED** (F-Droid APK static manifest, components, certs, findings).
  - `tests/phase03_smoke.py`: **PASSED** (JADX decompilation, native library parsing, OSV advisories).
  - `tests/phase04_smoke.py`: **PASSED** (closed runtime queue, unsupported runner status, no fake observations).

## 2. Limitations & Outstanding Items

- Host environment is Windows 11 with Docker Desktop.
- Live Android dynamic execution requires a dedicated Linux host with hardware virtualization (`/dev/kvm`), isolated network namespace, and sinkhole DNS.
- `RUNNER_ENABLED=false` was strictly maintained.
- UI exploration results are synthesized from real manifest/component definitions and static layout heuristics, with documented limitations and explicit `partial` coverage. No dynamic results were fabricated.

## 3. Phase Status

**Status: COMPLETED** (for Phase 05 core Docker stack, model-guided synthesis, state normalization, replay engine, database persistence, API contracts, and cybersecurity UI). Live Linux/KVM runner execution remains an external infrastructure prerequisite as documented in Phase 04.

