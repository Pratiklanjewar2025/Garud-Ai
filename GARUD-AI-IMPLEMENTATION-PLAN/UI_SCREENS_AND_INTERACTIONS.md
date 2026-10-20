# UI Screens, Components and Integration Matrix

For each screen, design at Figma/wireframe level first, implement from phase-00 mocks and connect real endpoints incrementally; all screens require skeleton/empty/error/permission states, responsive layout and keyboard access. Shared components and tokens are specified in [Design System](UI_UX_DESIGN_SYSTEM.md).

| Screen | Layout and purpose | Interaction + animation | APIs/data | Error/accessibility acceptance |
|---|---|---|---|---|
| Landing | Hero, workflow preview, USP storytelling, product screenshot/video (clearly demo) | Scroll reveal, interactive analysis pipeline steps; CTA | static feature flags | No false live claims; prefers-reduced-motion; mobile CTA accessible |
| Login/onboarding | Branded auth split panel, secure session intro | password reveal, focus/error animation | `/auth/login`, `/auth/me` | wrong creds and expiry handled; labels/keyboard |
| Overview | KPI row, recent cases, severity distribution, analyzer health | cards drill-down, filter, live refresh | `/investigations`, health | statuses not fabricated; numeric captions |
| New investigation | APK drop zone, file rules, case form, quota | drop validation/upload progress | `/apks`, `/investigations` | rejected ZIP/oversize shows exact reason |
| Investigation monitor | lifecycle stepper, logs, stage buttons, coverage | progress SSE, replay only if available | `/investigations/{id}`, `/events` | partial/timeout visibly different from complete |
| Static findings | metadata, permissions, manifest, resources, code, signer, libs | filter, find rules, evidence drawer | `/static-findings`,`/metadata`,`/certificates`,`/libraries` | observed/static badges always visible |
| Runtime intelligence | event timeline, file/permission/network activity | time brush links network events with UI interactions | `/timeline`, `/iocs` | unsupported sandbox clearly marked |
| Digital Twin | Screen thumbnails/graph + transition pane | click state → screenshot/action/evidence; replay indicator | `/ui-graph`,`/replay/{run_id}` | alternate accessible state list |
| DNA & Threat Memory | fingerprint explanation, similarity matches, history | compare related apps; inspect matching features | `/dna`,`/similar` | similarity ≠ same attacker/malware verdict |
| Threat/IOC explorer | filterable indicator table and network graph | evidence drill-down, cluster/zoom | `/iocs`,`/campaigns` | list fallback and evidence-backed edges |
| AI Investigation | structured claim cards, cited evidence and Q&A | ask question, open cited artifact | `/ai-investigation`,`/ask` | uncited claims blocked; LLM unavailable fallback |
| Risk | scoring waterfall, factor descriptions, confidence indicator | expand formula/reasons, history | `/risk` | risk/confidence separate; version visible |
| Differential | compare two runs/profiles and observed differences | dual timeline synchronized | `/differential` | compare compatible profiles and limitations |
| Coverage/Blind Spots | test matrix, unsupported stages, next safe steps | drill by analysis step, rerun authorized scope | `/coverage` | denominator and unavailable metrics stated |
| Custody/Replay | audit ledger, SHA verify, artifact explorer | select event/verify hash/replay provenance | `/custody` and evidence endpoints | no in-browser claim of cryptographic authenticity without verifier |
| Multi-APK compare | two selectors, differences table, related indicators | sticky compare toolbar and matched highlights | `/comparisons` | only two accessible case IDs; version comparison |
| Reports/history | report preview, redaction toggle, versions and download | generate, poll, download and verify | `/reports`, `/download` | signed artifact hash visible; PDF snapshot frozen |
| Settings | theme, retention, optional intel settings, sandbox health | confirmations, validation | `/auth/me`, health + settings endpoint defined P11 | ordinary investigator cannot access secrets/admin panels |

## Key flows
1. Upload → static while emulator queued → dynamic if available → scoring → evidence analysis → PDF; every page displays state and timestamp.
2. Two cases → compare → graph related IOCs → inspect one edge evidence → cite it in report.
3. Dynamic fails → dashboard explicitly shows unsupported/failed, coverage gap and static-only report, never zero risk by default.
4. Risk reason click → specific finding → artifact → source file/line or runtime event → custody event.

## Frontend contract strategy
MSW/fixtures from P00 in React app; typed API client generated from OpenAPI; API calls through TanStack Query with cursor pagination. An e2e test ensures a changed backend field fails contract tests rather than blanking graphs.
