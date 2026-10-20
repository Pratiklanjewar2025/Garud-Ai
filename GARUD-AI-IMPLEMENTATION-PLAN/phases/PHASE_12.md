# Phase 12 — Integration, hardening, benchmark and release

> **Execute only after previous phase acceptance.** Phase outputs are plans, not claims of implemented software. Companion documents: [Contracts](../DATABASE_AND_API_DESIGN.md) · [Architecture](../SYSTEM_ARCHITECTURE.md) · [Requirements](../MASTER_REQUIREMENTS_MATRIX.md) · [Configuration](../MANUAL_CONFIGURATION_CHECKLIST.md).

## 1. Phase Overview
- **Objective:** Make entire system deployable, tested, documented and honestly demoable.
- **Scope/requirements:** PS1–PS6; USP1–USP8; PDF1–19,22–25.
- **Dependencies:** Approved phase 11 contracts and green tests.
- **Prerequisites:** Docker engine + Compose; `.env`; synthetic APK fixture; optional Ollama model or threat feed if applicable.
- **Expected deliverables:** E2E green test suite, performance profile, security evidence, reproducible Docker release.
- **Gate:** No later phase consumes data until this phase writes canonical evidence with schema version, provenance, source run and validation result.

## 2. Implementation Features
1. Build test matrix of benign test apps, authorized suspicious fixtures, malformed APKs, corrupted archives, sandbox timeouts and adversarial APK strings.
2. Run contract/API/integration/UI regression, model response grounding, sandbox egress isolation, authentication, artifact provenance and PDF verification tests.
3. Measure upload→static latency, sandbox queue, exploration coverage, similarities precision@k, risk PR/F1, AI unsupported-claim rate, failure/retry counts.
4. Perform dependency/SBOM scanning for platform services, secret scanning, container image signing as feasible, database backup/restore and migration rollback.
5. Set Compose production overlay, TLS termination, least privilege, volumes, logging/alerting, retention and purge policy; keep sandbox on separate hardened Linux host.
6. Produce demo script with authorized fixture apps, explicit simulated vs observed evidence, one-APK and two-APK workflows, hardware sizing and known limitations.

## 3. Technology and Architecture
Use the common React/Vite → FastAPI → Celery/Redis → analysis workers architecture; PostgreSQL (including pgvector) records structured facts, MinIO stores immutable hashed artifacts. Keep third-party scanners behind bounded adapters; maintain evidence contract between analyzers and UI. Every job is assigned `{analysis_run_id}` and trace ID. See [technology choices](../TECHNOLOGY_DECISIONS.md).

```mermaid
flowchart LR
 A[Investigator or job trigger] --> B[FastAPI / queue]
 B --> C[Phase 12: Integration, hardening, benchmark and release]
 C --> D[Versioned evidence and artifacts]
 D --> E[UI / next phase]
 C --> F{'Timeout / unsupported / failed'}
 F --> G[Partial finding and coverage gap]
```

## 4. Exact Repository Changes
- `tests/integration/*` — phase-owned implementation and its tests
- `tests/security/*` — phase-owned implementation and its tests
- `tests/performance/*` — phase-owned implementation and its tests
- `infra/compose.prod.yaml` — phase-owned implementation and its tests
- `docs/runbooks/*` — phase-owned implementation and its tests
- `docs/DEMO_SCRIPT.md` — phase-owned implementation and its tests
- Add test fixtures in `tests/fixtures/` and integration tests corresponding to the files above; make the new module importable from its API/worker entrypoint.
- For every new configuration field update `infra/env.example`, compose service environment and versioned contract docs. For DB changes create an Alembic migration with both upgrade and downgrade where safely possible.

## 5. Detailed Backend Implementation
**Build order:** (a) schema/model contract → (b) pure extraction/decision function → (c) bounded integration adapter → (d) persistence → (e) Celery job with retries/timeouts → (f) REST read/write interface → (g) integration tests. Functions must accept `sample_id`, `analysis_run_id`, `case_id`, tool/config version, and return named typed records. Never mark a failed check as `clean`.

**Inputs:** authorized case, immutable sample SHA-256, versioned analyzer profile, upstream Finding/Evidence/IOC objects. **Outputs:** serialized schema-valid results plus immutable artifacts (when applicable); status `completed|partial|failed|unsupported|skipped` and reason. **Validation:** authorization, ownership, UUIDs, bounded artifact sizes, known tool names, mutually consistent timestamps and source links. **Errors:** 422 invalid schema; 409 conflicting state; 429 quota; 503 unavailable external service; retries only for transient errors, with idempotency key. **Storage:** transaction commits metadata and outbox notification before UI updates; upload bytes separately to MinIO with SHA verification.

**Security boundary:** Never trust names, strings, manifest URLs, LLM responses, screenshots or decompiled source from an APK. Use subprocess argument vectors (no shell interpolation), minimum privileges, sandbox budgets and input size limits. Dynamic runner is an independent, restrictive host and cannot access production databases or secrets.

## 6. Detailed Frontend Implementation
- **Page/component:** Investigation-oriented phase panel under authenticated app shell; fully designed shared page structure and functional UI components.
- **Layout:** Header breadcrumbs, status strip, searchable findings, collapsible evidence inspector, reference links, accessible error/empty states.
- **Interactions:** Trigger approved phase action where API permits; live job updates; filter by `observed|static|inferred`; open/download scoped evidence; keyboard focus and screenreader labels.
- **Animations:** Subtle progress feedback and graph transitions, disabled under `prefers-reduced-motion`; never decorate static-only evidence as runtime observed.
- **API/data:** Typed client using contracts below; streaming via SSE with polling fallback; display limitations and coverage warnings.
- **Responsive:** Two columns on desktop, stacked panels on mobile; tables horizontally scroll, graphs provide accessible text list alternative.

## 7. AI/ML and Security Implementation
- This phase uses deterministic rules and evidence extraction; never require AI for core function.
- Data sources: authorized APK fixtures, generated static/dynamic evidence, versioned intelligence snapshots; no unconsented live banking data.
- Evaluation: exact schema validation, negative tests for false alarms, evidence traceability, status when resources inaccessible, repeatability and test latency.
- **Security:** Sandbox malware; prompt-injection-hardening for all APK-controlled strings; annotate unsupported assertions and keep analysts in control.

## 8. Database and Storage
Core entities: `users`, `cases`, `apk_samples`, `investigations`, `analysis_runs`, `findings`, `evidence_artifacts`, `iocs`, `finding_evidence`, `audit_events`, `analysis_stage_runs`. Phase-specific tables and indexes are detailed in [DATABASE_AND_API_DESIGN](../DATABASE_AND_API_DESIGN.md). Create foreign keys to sample/run, unique keys for (hash, version) where cache-eligible, JSONB for versioned algorithm inputs, SHA-256 for every artifact, and indexes on case_id, run_id, created_at. Store large binary data only in MinIO, not DB blobs.

## 9. API Contracts
All endpoints have the common `problem+json` error envelope with `code`, `message`, `trace_id`, `retryable`, `details`. `X-Request-ID` and idempotency for POST operations. Major touchpoints for this phase:

| Method | Route | Auth | Response | Codes |
|---|---|---|---|---|
| `GET` | `/health` | Bearer investigator, except internal runner mTLS/shared runner credentials and health | `application/json` with data and meta envelope or documented binary upload | 200/201/202, 400/401/403/404/409/422/429/500/503 |
| `GET` | `/ready` | Bearer investigator, except internal runner mTLS/shared runner credentials and health | `application/json` with data and meta envelope or documented binary upload | 200/201/202, 400/401/403/404/409/422/429/500/503 |
| `GET` | `/api/v1/investigations/{id}` | Bearer investigator, except internal runner mTLS/shared runner credentials and health | `application/json` with data and meta envelope or documented binary upload | 200/201/202, 400/401/403/404/409/422/429/500/503 |
| `GET` | `/api/v1/reports/{id}/download` | Bearer investigator, except internal runner mTLS/shared runner credentials and health | `application/json` with data and meta envelope or documented binary upload | 200/201/202, 400/401/403/404/409/422/429/500/503 |

Example success envelope (schematic, contract values are illustrative):
```json
{"data":{"id":"550e8400-e29b-41d4-a716-446655440000","status":"partial","schema_version":"1.0","evidence_ids":["evi_fixture_01"]},"meta":{"trace_id":"trace_fixture"}}
```
For binary APK creation use `multipart/form-data`, return `202` with identifiers; for report download use scoped streaming URL, never embed unrestricted object-store links.

## 10. Docker Configuration
- Update `infra/compose.yaml` profiles and `infra/env.example` for this phase; pin image tags/digests after validation and use multi-stage production Dockerfiles.
- Network: `public-edge` only web/proxy; `backend-private` for API/worker/DB/Redis/MinIO; sandbox uses segregated host/network.
- Volumes: `pgdata`, `redisdata` where needed, `objectstore`, `model-cache` (optional); no APK volume shared with web container.
- Health: `/health` liveness, `/ready` readiness, PostgreSQL `pg_isready`, Redis ping, MinIO health; retry with backoff until dependency ready.
- Developer check: `docker compose --profile core config`, `docker compose --profile core up -d --build`, `docker compose ps`, `docker compose logs --tail=100`, `docker compose down`.
- For phase requiring sandbox, activate separately on supported Linux/KVM; never silently enable privileged Docker containers on unsupported systems.

## 11. Step-by-Step Implementation Sequence
1. Build test matrix of benign test apps, authorized suspicious fixtures, malformed APKs, corrupted archives, sandbox timeouts and adversarial APK strings.
2. Run contract/API/integration/UI regression, model response grounding, sandbox egress isolation, authentication, artifact provenance and PDF verification tests.
3. Measure upload→static latency, sandbox queue, exploration coverage, similarities precision@k, risk PR/F1, AI unsupported-claim rate, failure/retry counts.
4. Perform dependency/SBOM scanning for platform services, secret scanning, container image signing as feasible, database backup/restore and migration rollback.
5. Set Compose production overlay, TLS termination, least privilege, volumes, logging/alerting, retention and purge policy; keep sandbox on separate hardened Linux host.
6. Produce demo script with authorized fixture apps, explicit simulated vs observed evidence, one-APK and two-APK workflows, hardware sizing and known limitations.
7. Update contracts, fixtures, migration and API docs for every new output.
8. Write unit tests, run contract tests, launch Compose stack, then run integrated single-APK smoke test.
9. Record tool versions, performance, failure modes, screenshots/fixtures and known limitations in the handoff.

## 12. Manual Configuration Required
- **Mandatory:** Docker Engine + Compose, `.env` secrets generated locally, sample access authorization and CPU/RAM/disk budget; validate `docker compose config` and healthy core services.
- **Conditional mandatory:** Linux host with VT-x/AMD-V, `/dev/kvm`, isolated emulator images and blocked egress for dynamic/Digital Twin tests; verify `emulator -accel-check` and host firewall tests.
- **Optional:** Ollama model download when enabling AI, third-party intelligence API keys subject to terms and rate limits, public hostname/TLS for remote demo.
- See [per-platform instructions and checks](../MANUAL_CONFIGURATION_CHECKLIST.md). Offline-mode must degrade gracefully without guessing results.

## 13. Testing Strategy
- [ ] Clean clone completes core Compose startup and smoke tests with fixtures.
- [ ] On Linux/KVM sandbox runner can complete a controlled end-to-end dynamic sample.
- [ ] All eight USP acceptance tests and all PDF task traceability entries pass or limitations explicitly documented.
- [ ] Contract tests validate output against schema, including empty/failed/partial conditions.
- [ ] Unauthorized user denied across all read/write/report routes; malicious APK strings remain inert data.
- [ ] Existing green regression suite still passes after integration; add a synthetic fixture case demonstrating the new feature.
- [ ] `docker compose --profile core up --build -d && docker compose ps` works for supported core host.

## 14. Expected Working Output
A signed-in officer can use actual stored case data to reach the results this phase enables: **E2E green test suite, performance profile, security evidence, reproducible Docker release**. Every visible finding includes analysis status, evidence source, confidence/uncertainty and links to verifiable artifacts. Any unavailable subsystem says `unsupported` or `not run` instead of claiming negative detection.

## 15. Definition of Done
- [ ] Clean clone completes core Compose startup and smoke tests with fixtures.
- [ ] On Linux/KVM sandbox runner can complete a controlled end-to-end dynamic sample.
- [ ] All eight USP acceptance tests and all PDF task traceability entries pass or limitations explicitly documented.
- [ ] Schema/API/documentation and DB migration agree on field names, IDs and status values.
- [ ] No uncited AI conclusions, no public sample URLs, no live credentials in sandbox, and test artifacts meet retention/security rules.
- [ ] Compose logs show no unhandled stack traces during nominal sample flow.

## 16. Handoff to Next Phase
Produce final release audit and packaged demo instructions; no next phase.
- **Interfaces:** `GET /health`, `GET /ready`, `GET /api/v1/investigations/{id}`, `GET /api/v1/reports/{id}/download`.
- **Artifact examples:** JSON data envelope, manifest with SHA-256, one analyst-readable result screenshot, test logs, incomplete-case fixture.
- **Rollback strategy:** preserve prior schema version for readers; halt phase rollout if tests or custody verification fail.
