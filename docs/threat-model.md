# Phase 0 threat model and handling policy

## Assets and actors

Assets: investigator credentials, case ownership, uploaded samples, evidence integrity, analysis results, and network isolation. Trusted actors are authorized investigators and scoped services. APK authors, decompiled strings, manifest URLs, screenshots, threat feeds, and model output are untrusted input.

## Boundaries and controls

1. Browser to API: Phase 1 must implement real account authentication, case ownership on every route, rate limits, request IDs, scoped downloads, strict CORS, and safe rendering of APK-controlled strings. Phase 0 mock only serves synthetic records after a locally generated token.
2. API to core data: PostgreSQL, Redis, MinIO, and model service stay on private network; least-privilege service credentials, no public artifact URLs, object hash verification, no SQL blobs for binaries.
3. Static worker: never execute APK code; use bounded CPU, RAM, filesystem, time, subprocess argv, and non-root identity. Reject archive traversal and bombs at intake.
4. Dynamic runner: separate Linux/KVM host and network, disposable emulator, synthetic identities, denied routes to LAN/core/metadata endpoints, tightly controlled egress, signed short-lived job lease and artifact upload. No production credentials or analyst browser session in sandbox.
5. External intelligence/AI: opt-in provider disclosure, feed version/license, allowlisted read-only AI tools, citations for factual claims, prompt-injection-resistant treatment of APK text.

## Phase 0 fixture retention

Fixtures are hand-authored, contain no APK or personal data, and can be committed. Real APKs, raw traces, secrets, and generated `.env` are excluded from Git. Phase 1 must define actual object retention, deletion and custody policy before accepting real samples.

## Resource policy baseline

Static run target 5 minutes, dynamic run target 10 minutes, one dynamic runner at a time, and two static jobs only on a capable host. These are proposed budgets from the planning documents, not measured limits. Phase 1/4 must enforce and test them. On Windows Docker Desktop, dynamic mode remains unsupported without a separate Linux/KVM runner.
