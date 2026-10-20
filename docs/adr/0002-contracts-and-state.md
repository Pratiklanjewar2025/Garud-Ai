# ADR 0002: Versioned evidence and state vocabulary

**Status:** Accepted for Phase 0 contract baseline. **Date:** 2026-10-20.

All canonical JSON records include `schema_version: 1.0.0`, UUID IDs, run and case provenance, and typed timestamps. Finding severity describes potential impact; confidence describes support for the claim. `static`, `observed`, `inferred`, and `external` are separate source categories. An `observed` finding/event needs at least one evidence ID. An evidence artifact records SHA-256, byte length, source tool/version, locator, source run, and validation result; the object key is internal and removed from API output. A fixture artifact with `chain_event_id: null` has no custody chain yet. This must be labeled as a coverage gap until Phase 10.

Investigation transitions: `queued → intake → static → dynamic → correlation → scored → reported`. `dynamic` may be skipped with an explicit `unsupported` stage result before correlation. At each active stage, `partial`, `failed`, and `cancelled` are terminal investigation branches; resume creates a new analysis run. Stage results use `pending`, `running`, `completed`, `partial`, `failed`, `unsupported`, `skipped`. A timeout or unavailable tool never implies a clean result. API errors use `application/problem+json` with code, message, trace ID, retryability, and details. POSTs require a request ID and idempotency key in Phase 1.

The approved plans disagree on version notation (`1.0` example versus phase 00 versioned schemas). This registry uses semantic `1.0.0`. The database migration stores version text and shares status values with the schema. Breaking contract changes require a new schema version; readers must retain older schemas.
