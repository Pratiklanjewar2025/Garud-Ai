# System Architecture and Data Flow

## Architecture principles
Modular monolith for HTTP API; independent bounded Celery analysis workers; separate untrusted APK runner; deterministic signals and evidence before AI; one investigator login role (multiple accounts); asynchronous/partial analysis; searchable historical investigations. Frontend and API develop in parallel after contracts phase 00.

```mermaid
flowchart TD
  Officer[Investigator] --> Web[React/Vite UI]
  Web --> Proxy[TLS reverse proxy]
  Proxy --> API[FastAPI + authentication]
  API --> PG[(PostgreSQL + pgvector)]
  API --> Obj[(MinIO encrypted artifacts)]
  API --> Queue[(Redis/Celery)]
  Queue --> Static[Bounded static workers]
  Queue --> AI[LangGraph / Ollama worker]
  Queue --> Orchestrator[Sandbox orchestration gateway]
  Orchestrator -- signed job lease --> VM[Separate Linux/KVM runner]
  VM -- redacted artifacts --> Obj
  Static --> Obj
  Static --> PG
  AI --> PG
  API --> Reports[PDF/JSON generator]
```

## Trust boundaries
1. Edge: only reverse-proxy and frontend port public; all app APIs authenticated, CSRF/CORS matched to auth mode.
2. Core: database, Redis, MinIO, model serving inaccessible from outside; use service accounts and scoped credentials.
3. Scanner: decompilers and image processing under non-root CPU/memory/time quotas with restricted filesystem; treat scanner output as hostile.
4. Execution: untrusted APK runs on independently hardened runner, per-run disposable Android state, synthetic identities and severely restricted outbound network, no route to core or developer LAN. Signed uploader accepts bounded artifacts with artifact hashes.
5. Intelligence: optional external lookup requires consent, licensing and provider-limited data disclosure. Do not upload samples automatically.

## End-to-end workflow
1. Landing/login → submit APK (P01).
2. Quarantine + SHA-256 + case/job identifiers (P01).
3. Manifest/resources/signing (P02) and code/evasion/library/CVE (P03) → evidence records.
4. Isolated runtime (P04), UI exploration (P05) → observed events/screens/network.
5. IOC/ATT&CK enrichment (P06), DNA/cache/memory (P07).
6. Evidence-grounded RAG/agents (P08) and campaign/risk assessment (P09).
7. Chain of custody, differential run, blind spots (P10).
8. Side-by-side dashboard/forensic report (P11); acceptance/release (P12).

## Event handling and fallbacks
Outbox publisher after DB commit emits `investigation.stage.changed`; UI SSE listens with sequence number, reconnect Last-Event-ID or GET status polling. Task retries idempotently per `(run_id, phase, analyzer_version)`. Each stage records `pending/running/completed/partial/failed/unsupported/skipped`; if VM cannot run, static findings remain available, report states dynamic unsupported, confidence and coverage adjusted.

## Evidence contract example
Each Finding: `id`, `case_id`, `run_id`, `rule_id`, `title`, `observation_kind`, `status`, `severity`, `confidence`, `evidence_ids`, `tool_version`, `first_seen`, `limitations`. Each artifact has hash, byte_length, MIME, object_key, custody event and source locator. Risk score is deterministic and never directly assigned by an LLM.

## Non-functional targets (initial engineering gates, not measured results)
- Core API health within 60s of Compose startup after warm images; 1 test APK upload and static processing smoke test.
- Per-sample static budget default 5 minutes, dynamic 10 minutes configurable; timeout results explicit partial evidence.
- Core support ≥2 simultaneous static jobs on capable demo machine, 1 dynamic runner by default; load-test before changing limits.
- All operator actions auditable, samples retained by policy, external egress disabled by default.
