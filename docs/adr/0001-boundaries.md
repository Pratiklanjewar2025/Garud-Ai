# ADR 0001: System boundaries and phase ordering

**Status:** Accepted for Phase 0 contract baseline. **Date:** 2026-10-20.

The React client talks to a modular FastAPI service. PostgreSQL holds case metadata and pgvector data; MinIO stores hashed artifacts; Celery workers use Redis. Static workers are bounded and non-root. The Android runner is a separate Linux/KVM host, with no direct database or production credential access. AI consumes deterministic evidence and cannot create observed facts.

Phase 0 publishes contracts, a mock API, a typed preview, fixtures, and a migration design. Phase 1 implements real authentication, ingestion, queue, and storage. The generic Phase 0 prose also asks for a signed-in officer and a single-APK scan; those would imply Phase 1 functionality and conflict with the explicit Phase 0 mock deliverables and phase ordering. We validate a synthetic read flow now and retain the real APK smoke test as a Phase 1 gate. The preview token is a local mock gate, not investigator authentication.

Architecture review record: this design covers edge, core, scanner, sandbox, and optional intelligence trust boundaries. Production deployment needs a separate security review and measured resource quotas before live samples.
