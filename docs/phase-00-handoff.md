# Phase 0 handoff and deviations

## Coverage

Contracts model investigations, runs, findings, evidence, IOCs, certificates, libraries, UI states, behavior events and risk assessments for PS1–PS6 and USP1–USP8. Phase 0 covers architecture and interface design only; it does not claim any PS or USP functional implementation. PDF task numbers 20–21 are absent from the supplied plan and remain unspecified.

## Preview and fixture policy

The synthetic XML manifest is not a packaged APK and was not scanned. `manifest.json` records its hash and explicitly says no APK exists. The fixture investigation is partial; the UI states that runtime was not run, and no runtime observation is asserted. `incomplete-investigation.json`, `failed-run.json`, and `empty-findings.json` exercise non-success and empty states. There is no public sample URL or real credential. The API strips internal object keys.

`contract-examples.json` contains schema-only examples for future entities. Its UI state, behavior event and risk score are illustrative shapes, not measurements or assertions about the synthetic case.

## Plan inconsistencies

- Phase 00 requests a real single-APK integrated smoke test and signed-in officer while Phase 01 owns ingestion and auth. Phase 0 runs a synthetic contract/read smoke test; real APK acceptance is the Phase 1 gate.
- Phase 00 lists a full Compose service topology but Phase 01 explicitly creates that core. Phase 0 Compose runs mock API and web only; PostgreSQL/Redis/MinIO join in Phase 1.
- The example contract uses `schema_version: 1.0` and non-UUID `evi_fixture_01`; the typed schema uses `1.0.0` and UUIDs consistently.
- Phase 00 asks for artifact custody while Phase 10 owns a full append-only chain. The Phase 0 evidence contract contains `chain_event_id`; `null` means the chain is not yet established.

## Follow-up prerequisites

Phase 1 must implement persistent service credentials from local `.env`, real account bootstrap, database migration application, safe APK quarantine, stage outbox and queue, plus storage hash verification. A real APK fixture requires authorization and packaging before the Phase 1 intake smoke test. Android KVM and Ollama are future conditional requirements, not Phase 0 setup.

## Phase 01 resolution

The deferred real APK smoke test passed during Phase 01 with the public F-Droid 1.23.2 APK. It was parsed, stored, hash-verified, and processed as intake evidence without execution. See [Phase 01 handoff](phase-01-handoff.md) for the test record. The Phase 00 synthetic preview remains available on the separate `preview` Compose profile.
