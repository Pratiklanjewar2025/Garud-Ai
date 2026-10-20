# Phase 01 handoff

## Status and scope

Phase 01 implements authenticated, owner-scoped APK intake, quarantine storage, and a durable Celery job pipeline. The Phase 00 preview remains on Compose profile `preview`; core data is separate. APKs are parsed only as bounded ZIP archives, never extracted or run by an application container. Intake is a file-integrity result, not a malware verdict. Static analysis, dynamic execution, AI conclusions, reports, and a full append-only custody chain remain future phases.

## Services and configuration

`docker compose --env-file .env -f infra/compose.yaml --profile core up -d --build` starts Postgres with pgvector, Redis, MinIO, migration job, API, worker, Celery beat, React web, and a loopback reverse proxy at `http://localhost:4173`. API, queue, database, and object store have no host ports. `infra/env.example` lists required local secrets. Migrations `0001`–`0003` were applied; `0003` enables the `vector` extension. The Docker volumes `pgdata`, `redisdata`, and `objectstore` persist between restarts. The MinIO quarantine bucket has versioning enabled and the app principal is scoped to that bucket; object contents are also encrypted with local AES-GCM before upload. Losing or changing `ARTIFACT_ENCRYPTION_KEY` makes prior objects unreadable; back it up securely with the database and object volume. Do not commit `.env` or APK files.

The former official MinIO Docker Hub images were unavailable during verification. The Compose build uses a digest-pinned community binary build of archived MinIO source, plus a digest-pinned `mc` image. This is a local development stack. Before any external production deployment, review maintenance and security support for the object store, provision TLS and managed secrets, and define backup and retention policy.

Create investigator accounts with `python -m api.app.auth.bootstrap EMAIL --stdin-password` in the API container. No default user or password exists. See the root README for a PowerShell example. The single role supports multiple independent users.

## Intake and API invariants

- Uploads are capped at 25 MiB by default. Filename, claimed content type, ZIP header, ZIP CRC, entry count, traversal, symlinks, encryption, decompression total and ratio are checked before storage. ZIP members are never extracted. Case custody is distinct even when sample bytes deduplicate by SHA-256.
- Upload metadata and queued outbox event commit in one database transaction after object upload. Beat dispatches queued events every three seconds. The worker retries transient object failures with bounded backoff, checks the stored SHA-256, and writes one versioned evidence row per run. Duplicate delivery is safe. Cancellation is checked before evidence commit.
- Access JWTs last 15 minutes; opaque refresh tokens last seven days and rotate with access IDs. Logout revokes the session. Redis enforces login and mutation rate limits. Every read, download, write, and SSE subscription checks ownership. Downloads use signed bearer access and are verified before delivery; object keys are not published.
- `schema_version=1.0.0` investigation and evidence records preserve Phase 00 contract fields. `chain_event_id=null` records that the Phase 10 custody chain is not yet implemented. Intake yields `partial` overall coverage, with an explicit unsupported static-analysis event and no fabricated findings.

## Verification record

On 2026-10-20, `python -m pytest -q` passed **26 tests**. It emitted one warning from the local Python installation's `requests` dependency versions; no test failed. `npm run build` and both Docker web builds passed. Core Compose services were healthy, migration head was `0003_pgvector`, and the Phase 00 preview on port 4174 served its synthetic fixture. The optional sandbox overlay passed Compose configuration validation but was not run on Windows because it requires Linux `/dev/kvm`.

`python tests/phase01_smoke.py tests/fixtures/fdroid-1.23.2.apk` passed all checks: invalid ZIPs, path traversal, bomb limits, unauthorized access, JWT refresh/logout, case ownership, upload/case/run idempotency, dedup with separate custody, queue publication, duplicate task delivery, cancellation, SSE, schema-valid canonical evidence, encrypted download, and persistence after API restart. The tested real sample was the [F-Droid client release 1.23.2](https://f-droid.org/repo/org.fdroid.fdroid_1023052.apk), kept only in an ignored local fixture path. Local SHA-256: `985f5181d48bb6bafd54083a048b391271e0ab28385881cc41294fb01a222762`. No install or execution occurred.

`python tests/phase01_ui_smoke.py` passed a browser login, APK upload, live partial result, and horizontal overflow checks at desktop and 390 px mobile widths. Review artifacts: [desktop result](screenshots/phase01-result.png), [mobile result](screenshots/phase01-result-mobile.png), [desktop login](screenshots/phase01-login.png), and [mobile login](screenshots/phase01-login-mobile.png). The [Phase 01 OpenAPI](../contracts/openapi-phase01.json) was generated from the running FastAPI app and validated. The Phase 00 OpenAPI remains a separate contract.

During verification, the original MinIO image reference was unavailable, the MinIO client needed an explicit local region, and the proxy needed dynamic service-name resolution after container recreation. These were fixed and rechecked. No unhandled tracebacks appeared in the final nominal intake logs.

Remaining scope boundary: Phase 01 does not verify APK signing schemes or Android package semantics beyond the planned safe ZIP/manifest/DEX checks. It does not claim the file is benign. The archived community MinIO build is suitable for this loopback development environment; production deployment needs a maintained object-store choice, TLS, secret management, retention, and backup policy.

## Next phase interface

Phase 02 can consume `apk_samples`, `analysis_runs`, `evidence_artifacts`, and queued outbox events. Its static analyzers should write evidence and findings using contract schema 1.0.0, keep errors as coverage gaps, and avoid changing intake evidence semantics. A dedicated sandbox host is required before any dynamic execution.
