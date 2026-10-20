# Continuous Integration, Verification and Benchmarking

## Test pyramid and phase gates
- P00: schema/OpenAPI lints and static fixture type checks.
- P01: auth/session, file validation, ZIP bomb/traversal, queue idempotency, object hashing, migrations and Compose startup.
- P02–P03: known manifest, signature, API rule, native/library inventory, confirmed CVE fixtures; malicious-inspired and hard-negative benign samples.
- P04: emulator synthetic app install, screenshot, logcat, file/network event instrumentation, egress firewall denial and automated reset.
- P05: deterministic UI state/edge expected fixture, action/replay event correlation.
- P06: offline threat corpus IOC retrieval, feed timeout, ATT&CK validation, source provenance.
- P07: exact cache hit, version invalidation, DNA nearest neighbor precision@k/recall@k and false-family matches.
- P08: cited answer quality, abstention for missing evidence, prompt injection in APK resources, tool permission boundary.
- P09: relationship edge provenance, attacker-attribution restraint, rule risk determinism and confidence calibration.
- P10: evidence hash tamper detection, custody event history, differential analysis profile match, blind-spot status and limits.
- P11: Playwright case creation→analysis→findings→comparison→report; axe/accessibility/keyboard and responsive checks.
- P12: full authenticated demo, failure injection, benchmark, dependency/SBOM scanning, recovery and release acceptance.

## Baseline metrics
| Metric | How computed | Initial target type |
|---|---|---|
| Scanner rule precision/recall | labeled fixtures, separate benign/malicious scenarios | report observed score; establish threshold after corpus |
| DNA top-k precision | valid same-family pairs vs unrelated | evaluate by labeled family, never invent percentage |
| Sandbox event completeness | instrumented synthetic app emitted vs captured events | test known expected events |
| UI exploration coverage | visited unique reachable states / known reachable states in test app | bounded replay with explicit denominator |
| Risk precision/F1 | labeled balanced + real-world-skew test splits | tune threshold based on false positives |
| AI groundedness | claims with verified evidence ID / all factual claims | target 100% citation validity on controlled test |
| Custody integrity | exported artifacts verified / total exported | must be 100% for deliverable artifacts |
| Job resilience | retries, stalls, cancellation and partial results under faults | bounded, no lost case |
| UX accessibility | keyboard navigation/automated violations | zero critical violations |

## CI flow
1. Lint/format/types/schema/OpenAPI.
2. Unit tests and isolated integration DB migrations.
3. Compose smoke test with fake worker and benign APK, PDF artifact hash check.
4. Static pipeline fixture tests and security scanners.
5. Optional KVM runner test on dedicated Linux host with strict sandbox network.
6. Contract snapshots comparing generated OpenAPI to frontend types; Playwright browser E2E.
7. Release gate: backup restore, migration rollback, scanner ruleset/model version pinned, reports reproducible and downloadable.

## Golden demonstration
Use authorized training apps (one benign, one intentionally suspicious with harmless simulated behaviors, one repackaged relative). Show upload, evidence references, sandbox trace, Digital Twin state, variant similarity, historical RAG, agent cited explanation, connected IOC graph, risk/confidence, custody verifier, differences, blind spots, and exported PDF. On static-only hardware explicitly show unavailable dynamic features, not fictional recordings.
