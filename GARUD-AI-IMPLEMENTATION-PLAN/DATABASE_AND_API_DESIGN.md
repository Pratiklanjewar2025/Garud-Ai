# Database and API Design — Canonical Contracts

## PostgreSQL schema and key fields
Each table includes `created_at timestamptz`, `updated_at`, generated UUID PK and appropriate ownership audit where relevant.

| Table | Critical columns | Indexes / notes |
|---|---|---|
| `users` | id, email unique, password_hash, role=`investigator`, active | email unique |
| `cases` | id, owner_id FK, case_no, title, status | owner_id, case_no unique |
| `apk_samples` | id, sha256 unique, sha1, md5, object_key, size, package_name, manifest_json | sha256 unique; quarantined upload |
| `investigations` | id, case_id, sample_id, latest_run_id, status | case_id + created_at |
| `analysis_runs` | id, investigation_id, analyzer_profile, tool_versions JSONB, sandbox_profile, started_at, ended_at, status | investigation_id + created_at |
| `analysis_stage_runs` | id, run_id, stage, state, retry_no, error_code, coverage_status | unique(run_id,stage,retry_no) |
| `findings` | id, run_id, rule_id, title, severity, confidence, observation_kind, explanation, limitations, status | run_id, rule_id, severity |
| `evidence_artifacts` | id, run_id, kind, object_key, sha256, byte_length, mime, locator JSONB | sha256, run_id |
| `finding_evidence` | finding_id, evidence_id, relevance | composite PK |
| `iocs` | id, kind, canonical_value, first_seen, source_kind, verified_contact | kind/value indexes; sensitive handling |
| `ioc_observations` | id, run_id, ioc_id, evidence_id, observed_at | run_id, ioc_id |
| `certificates` | id, sample_id, scheme, fingerprint, subject, issuer, validity, verification_status | sample_id, fingerprint |
| `libraries` | id, sample_id, purl, version, detection_confidence, source_evidence_id | purl, sample_id |
| `vulnerabilities` | id, library_id, vuln_id, source, matched_version, evidence_id | vuln_id |
| `behavior_events` | id, run_id, ts, event_type, source, artifact_id, payload JSONB | run_id/ts |
| `network_flows` | id, run_id, ts, src, dst, hostname, protocol, observation_level, evidence_id | run_id/ts, hostname |
| `ui_states` | id, run_id, state_hash, activity, screenshot_id, ui_xml_id | run_id/state_hash |
| `ui_transitions` | id, run_id, source_state_id, target_state_id, action JSONB, event_range JSONB | run_id/source_state_id |
| `dna_profiles` | id, sample_id, version, feature_vector VECTOR, feature_map JSONB, availability_mask | sample_id/version, vector ANN |
| `cache_entries` | id, sample_sha256, analyzer_version, rule_version, intel_snapshot, result_id, expires_at | unique composite key |
| `memory_records` | id, sample_id, hypothesis, analyst_verdict, evidence_ids JSONB, revision | sample_id, revision |
| `knowledge_documents` | id, origin, hash, version, source_url, access_level, document_text | hash/version |
| `knowledge_chunks` | id, document_id, ordinal, embedding VECTOR, locator | vector ANN/document_id |
| `entity_edges` | id, from_type, from_id, edge_type, to_type, to_id, evidence_id, confidence, observed_at | from/to endpoints; time |
| `risk_assessments` | id, run_id, score, severity, confidence, factor_weights JSONB, version, reason_ids JSONB | run_id/version |
| `ai_investigations` | id, run_id, model_name, prompt_version, claims JSONB, evidence_ids, status | run_id |
| `custody_events` | id, case_id, artifact_id, actor_id, action, occurred_at, before_hash, after_hash, event_digest | case_id/timestamp, append-only |
| `coverage_results` | id, run_id, checks JSONB, complete_count, attempted_count, gaps JSONB, next_steps JSONB | run_id |
| `differential_results` | id, run_a_id, run_b_id, differences JSONB, environment_notes | pair unique |
| `reports` | id, run_id, version, object_key, sha256, signed_manifest_id, exported_at | run_id/version |
| `audit_events` | id, actor_id, case_id, action, resource_type, resource_id, metadata JSONB | actor, case_id/time |

## Required contract examples (typed schemas phase 00)
`Finding`: `{id, schema_version, run_id, rule_id, observation_kind:'static'|'observed'|'inferred'|'external', severity:'info'|'low'|'medium'|'high'|'critical', confidence:0..1, evidence_ids:[UUID], limitations:[string], tool_version, created_at}`. No observed finding without evidence.

`Investigation`: `{id,case_id,sample_id,latest_run_id,status:'queued'|'intake'|'static'|'dynamic'|'correlation'|'scored'|'reported'|'partial'|'failed'|'cancelled',coverage_status}`.

`EvidenceArtifact`: `{id,run_id,kind,sha256,byte_length,object_key,source_tool,created_at,locator,chain_event_id}`. Artifact object key not exposed to client; API serves scoped download.

`RiskAssessment`: `{score:0..100, severity,confidence:0..1,model_version,factors:[{name,points,evidence_ids}],limitations}`. Risk and confidence independent.

## Primary endpoint catalog
| Route | Method | Input | Output |
|---|---|---|---|
| `/api/v1/auth/login` | POST | email/password | access token + session metadata |
| `/api/v1/auth/me` | GET | bearer | user |
| `/api/v1/apks` | POST | multipart apk, case_id | sample_id,sha256,upload status |
| `/api/v1/investigations` | POST | case_id,sample_id,profile | investigation/run IDs, queued status |
| `/api/v1/investigations` | GET | cursor,filter | paginated cases |
| `/api/v1/investigations/{id}` | GET | path | structured overview |
| `/api/v1/investigations/{id}/events` | GET | SSE | stage events and sequence |
| `/api/v1/investigations/{id}/metadata` | GET | path | metadata |
| `/api/v1/investigations/{id}/static-findings` | GET | filters | findings |
| `/api/v1/investigations/{id}/timeline` | GET | path | behavior events |
| `/api/v1/investigations/{id}/ui-graph` | GET | path | states/edges |
| `/api/v1/investigations/{id}/iocs` | GET | path | IOC observations |
| `/api/v1/investigations/{id}/similar` | GET | limit | explained related samples |
| `/api/v1/investigations/{id}/ai-investigation` | GET/POST | optional question | cited claims |
| `/api/v1/investigations/{id}/campaigns` | GET | path | related clusters |
| `/api/v1/investigations/{id}/risk` | GET | path | score and factors |
| `/api/v1/investigations/{id}/custody` | GET | path | append-only audit chain |
| `/api/v1/investigations/{id}/differential` | GET | two runs | typed diffs |
| `/api/v1/investigations/{id}/coverage` | GET | path | coverage matrix |
| `/api/v1/comparisons` | POST | two IDs | comparison ID |
| `/api/v1/comparisons/{id}` | GET | path | side-by-side findings |
| `/api/v1/investigations/{id}/reports` | POST | version/redaction policy | report_id |
| `/api/v1/reports/{id}/download` | GET | path | PDF/JSON stream |
| `/api/v1/evidence/{id}/download` | GET | path | short-lived access-controlled stream |
| `/health` / `/ready` | GET | none | service status |

## HTTP and event protocol
- JSON success `{data:{...},meta:{trace_id,cursor?}}`; failure RFC7807-style `application/problem+json` `{type,title,status,code,message,trace_id,retryable,details}`.
- 202 async jobs, 201 created resource, 409 invalid transition/duplicate idempotency collision, 422 bad input, 429 rate/quota, 503 unavailable optional analyzer.
- SSE event `{event_id,run_id,stage,status,percent,created_at}`. Percent means stages complete, never invented malware scan completeness.
- API documentation from FastAPI OpenAPI frozen at P00 and contract tests gate subsequent changes; breaking changes increment schema version.
- API uses investigator bearer auth except runner API signed short-lived lease and mTLS on isolated channel. All object access scoped to case ownership.

## Phase 01 implemented intake extension

Migration `0002_intake_pipeline` adds `auth_sessions` (rotating refresh hash and current access JWT ID), `sample_intakes` (one custody record per upload and case), `idempotency_records`, and `outbox_events`. `evidence_artifacts` has a unique `(run_id, kind)` key for idempotent intake evidence. The app uses one role, `investigator`, and operator-created accounts only.

`POST /api/v1/auth/login` accepts `{email,password}` and returns signed 15-minute access and opaque rotating seven-day refresh tokens. `POST /api/v1/auth/refresh` rotates both tokens; `POST /api/v1/auth/logout` revokes the session. `GET /api/v1/auth/me` returns the account. All case and evidence routes check current session and case ownership. Requests with a forged or expired token get 401.

`POST /api/v1/apks` accepts multipart `file` plus optional `case_id` and `title`. It creates a case when none is supplied and returns 202 with `case_id`, `sample_id`, SHA-256/SHA-1/MD5, `investigation_id`, `analysis_run_id`, and `status=queued`. SHA-1/MD5 are informational. An optional `Idempotency-Key` replays the same upload result; reuse with different content returns 409. Exact sample SHA-256 deduplication reuses encrypted bytes while every upload gets a separate `sample_intakes` custody record. `POST /api/v1/investigations` accepts `{case_id,sample_id}` and requires `Idempotency-Key`.

`GET /api/v1/cases` and `GET /api/v1/investigations` return `data` arrays with `meta.cursor`; `limit` is 1–100. `GET /api/v1/investigations/{id}` returns the versioned Investigation schema. `GET /api/v1/investigations/{id}/findings` is empty in Phase 01 because intake does not produce malware findings. `GET /api/v1/investigations/{id}/evidence` omits internal object keys. `GET /api/v1/evidence/{id}/download` requires a signed bearer token and case ownership, then decrypts and verifies the object before streaming. `GET /api/v1/investigations/{id}/events` is an SSE stream of outbox events, reconnectable with `cursor`. The UI polls status every five seconds if SSE is unavailable. `POST /api/v1/investigations/{id}/cancel` stops pending/running intake without creating evidence.

Intake evidence is `schema_version=1.0.0`, `kind=apk_intake`, `observation_kind=static`, `validation_result=verified`, with source tool `garud-intake` and a source sample locator. During Phase 01 the worker marked static analysis unsupported; the Phase 02 extension below queues static inspection after intake. No clean verdict or observed runtime behavior is emitted.

## Phase 02 static profile extension

Migration `0004_static_profile` adds `static_results` (one versioned result per run), `certificates` (run/sample signer metadata), and optional `findings.source_locator` (decoded manifest file/line/hash or resource file/line/hash). Phase 02 intake now queues a `static` stage after verified intake. Existing Phase 01 investigations can queue it with `POST /api/v1/investigations/{id}/static` and an `Idempotency-Key`. The run/investigation remains `partial` after static completion because dynamic coverage is not available yet; the static stage itself is `completed` or `partial` according to its own gaps.

Owner-scoped `GET /api/v1/investigations/{id}/metadata`, `/permissions`, `/components`, `/certificates`, and `/resources` return `{data,meta}` envelopes with stage status, named facts, coverage gaps, and evidence IDs. `/findings` now reads persisted evidence-linked static findings, with `/static-findings` as an alias. Signing status is `valid|invalid|unknown`; an invalid signature is a verification result and does not create a malware finding. The parsed manifest (`static_manifest`), profile, resource inventory, redacted indicators, and signer details are encrypted, SHA-256 checked evidence artifacts. Downloading the decoded manifest requires an explicit `X-Sensitive-Export-Reason` header (8–200 characters), which is audited. Other downloads remain scoped by case ownership. The APK sample object is still available only through the existing scoped intake evidence route.

`contracts/schemas/StaticProfile.json` defines the worker's versioned structured result; `Finding.json` adds optional `source_locator` and `Certificate.json` adds optional validity timestamps without changing schema version 1.0.0. The generated Phase 02 OpenAPI is `contracts/openapi-phase02.json`. No raw credential candidate is returned by analysis routes or redacted evidence exports.

## Phase 03 code and composition extension

Migration `0005_code_analysis` adds one `code_results` row per run, canonical `libraries` rows and exact-match `vulnerabilities` rows. A finished structural stage queues `code.queued` in the same transaction; the outbox dispatches idempotent `garud.code`. Existing Phase 02 cases can use owner-scoped `POST /api/v1/investigations/{id}/code` with `Idempotency-Key`. A failed decompiler or exhausted budget records `partial`/`failed` and a gap, never a clean verdict.

Owner-scoped `GET /api/v1/investigations/{id}/code` returns capability references, decompiler statuses, source file hashes and gaps. `/evasion` returns static evasion indicators. `/libraries` returns canonical `Library` records, ELF metadata, vetted matches and advisory coverage status. `/static-findings` and `/findings` include new evidence-linked code findings. New encrypted, hash-verified artifacts are `code_profile`, `code_native`, `code_inventory` and `code_sources`. Exporting the bounded matched-source ZIP requires an audited `X-Sensitive-Export-Reason` of 8–200 characters. API envelopes remain `{data,meta}` and all new routes enforce bearer auth and case ownership.

`contracts/schemas/CodeProfile.json` validates the worker result. `Library.json` adds optional license, source confidence and locator fields at schema version 1.0.0. `contracts/openapi-phase03.json` freezes the corresponding FastAPI route schema. Findings remain `observation_kind=static`; capability and evasion references do not assert runtime execution. The built-in OSV snapshot contains a selective reviewed record, so unmatched components remain unassessed and advisory coverage is `partial`.
## Phase 04 isolated runtime extension

Migration `0006_runtime` adds `dynamic_jobs` (one lease-controlled job per run), `runtime_results` (one versioned status/coverage record per run), `behavior_events` and `network_observations`. Behavior and network rows reference an encrypted, SHA-256-verified `evidence_artifacts` object. Case/run/sample foreign keys and run/time indexes support owner-scoped reads. Job statuses are `pending|leased|running|completed|partial|failed|unsupported|cancelled`; a missing or expired runner becomes `unsupported` or `partial`, never a clean observation. `RuntimeProfile.json`, `BehaviorEvent.json` and `NetworkObservation.json` define the public shapes. `sandbox/profiles/default.json` is the immutable runner input; its SHA-256 scopes a job and lease.

`POST /api/v1/investigations/{id}/dynamic` requires investigator authorization, case ownership, `Idempotency-Key`, a completed/partial code stage, and configured runner credentials. It returns a job ID and status. `GET /api/v1/investigations/{id}/timeline` returns `{schema_version,status,runner_available,reason,coverage,gaps,install_status,launch_status,events,network}` inside the common `{data,meta}` envelope. Each event/network item includes its evidence IDs; no object key or unscoped URL is exposed. `GET /api/v1/evidence/{evidence_id}/download` remains the existing owner-scoped artifact route.

The isolated runner uses HMAC-signed, nonce-protected requests through an optional mTLS ingress. `POST /api/v1/internal/runner/lease` accepts `{profile_sha256,kvm_available,isolation_verified}` and returns an idle or leased job with a short-lived scoped token. `GET /api/v1/internal/runner/{job_id}/sample` requires that token and returns the verified APK bytes. `POST /api/v1/internal/runner/{job_id}/heartbeat` renews or kills the lease. `POST /api/v1/internal/runner/{job_id}/artifacts` accepts bounded SHA-256-checked base64 artifacts (`runtime_trace`, optional `runtime_logcat`, `runtime_pcap`, `runtime_screenshot`); it validates scope, status, timestamps, source coverage and schema before persisting canonical evidence. The ordinary public proxy denies `/api/v1/internal/runner/`. See `contracts/openapi-phase04.json` for the generated route snapshot and `docs/phase-04-setup.md` for the external host boundary.
