# GARUD-AI — Implementation Blueprint

**Status: Roadmap. Phases 00 and 01 are implemented; later phase documents remain plans.** See [project progress](../docs/progress.md) and the [Phase 01 handoff](../docs/phase-01-handoff.md). Created 2026-10-19 from the supplied GARUD-AI master requirements and 2-page PDF task list, cross-checked against the 6 PS requirements and 8 USPs in the conversation. No role/member assignments.

## Exact phase count: 13

| Order | Phase | Goal |
|---|---|---|
| 00 | [Phase 00 — Architecture, contracts and evidence vocabulary](phases/PHASE_00.md) | Freeze system boundary, schemas, decisions, fixtures and threat model |
| 01 | [Phase 01 — Docker foundation, authentication, intake and job pipeline](phases/PHASE_01.md) | Make a real end-to-end authenticated upload and queued analysis with durable storage |
| 02 | [Phase 02 — Static identity, manifests, permissions, resources and signing](phases/PHASE_02.md) | Deliver core evidence-producing Android structural scanner |
| 03 | [Phase 03 — Decompilation, sensitive APIs, evasion and composition analysis](phases/PHASE_03.md) | Deliver extensible static security rules plus native/library inspection |
| 04 | [Phase 04 — Isolated dynamic runner and runtime telemetry](phases/PHASE_04.md) | Make controlled APK execution observable and safe |
| 05 | [Phase 05 — Digital Twin UI exploration and controlled replay](phases/PHASE_05.md) | Make USP2 a measured UI-state/behavior map, not a mock animation |
| 06 | [Phase 06 — Threat intelligence, IOC enrichment and ATT&CK](phases/PHASE_06.md) | Deliver evidence-vetted external context without overstating attribution |
| 07 | [Phase 07 — Malware DNA and Threat Memory](phases/PHASE_07.md) | Deliver USP1 and core historic reusable intelligence |
| 08 | [Phase 08 — Cybersecurity RAG and multi-agent investigation](phases/PHASE_08.md) | Deliver USP3 and USP4 with source grounded reasoning and bounded tool permissions |
| 09 | [Phase 09 — Campaign correlation and explainable risk](phases/PHASE_09.md) | Deliver USP5, scenario correlation and measurable independent scores |
| 10 | [Phase 10 — Forensic chain, differential runs and blind spots](phases/PHASE_10.md) | Deliver USP6, USP7 and USP8 with reproducible evidentiary artifacts |
| 11 | [Phase 11 — Premium investigation UI, comparison and forensic reports](phases/PHASE_11.md) | Deliver one coherent officer experience with all requirements and all eight USPs surfaced |
| 12 | [Phase 12 — Integration, hardening, benchmark and release](phases/PHASE_12.md) | Make entire system deployable, tested, documented and honestly demoable |

## Design summary
- **UI:** React, TypeScript, Vite, Tailwind CSS, Radix/shadcn-style primitives, Motion animations, React Flow, Cytoscape.js, Recharts.
- **API:** FastAPI, Pydantic, SQLAlchemy, Alembic, Celery and Redis.
- **Storage:** PostgreSQL + pgvector for transactional and vector data; MinIO/S3 for encrypted evidence artifacts. Begin relationship edges in PostgreSQL; Neo4j is optional until graph scale justifies it.
- **Static:** Androguard, Apktool, JADX, apksigner, deterministic YAML rules; optional MobSF adapter. **Runtime:** independent Linux/KVM Android emulator, ADB/UIAutomator2, controlled instrumentation/traffic capture.
- **AI:** Ollama model provider abstraction + LangGraph; tool-driven evidence first, LLM interpretation only after deterministic analysis.
- **Docker:** Compose runs core stack; untrusted APK sandbox never shares production trust boundary. Dynamic analyzer needs supported Linux/KVM setup.

## Source coverage
- PS1 Static manifest/resources; PS2 Dynamic; PS3 permission/API/evasion; PS4 network/cert/library; PS5 threat intelligence/risk; PS6 dashboard/comparison/forensic report.
- USP1 Malware DNA/cache; USP2 Digital Twin; USP3 RAG/Threat Memory; USP4 Multi-Agent; USP5 Campaign/Exfiltration; USP6 Chain/Replay; USP7 Differential; USP8 Blind Spots.
- PDF tasks: 1–19 and 22–25; task numbers 20 and 21 are **not printed in the user-supplied PDF** and are not invented.

## Reading order
1. [Architecture](SYSTEM_ARCHITECTURE.md) → [Decisions](TECHNOLOGY_DECISIONS.md) → [Requirements](MASTER_REQUIREMENTS_MATRIX.md).
2. [DB and API](DATABASE_AND_API_DESIGN.md), [Docker](DOCKER_DEVELOPMENT_GUIDE.md), [Manual prerequisites](MANUAL_CONFIGURATION_CHECKLIST.md).
3. [Design system](UI_UX_DESIGN_SYSTEM.md), [Screens](UI_SCREENS_AND_INTERACTIONS.md), [USP matrix](USP_IMPLEMENTATION_MATRIX.md), [Testing](TESTING_AND_INTEGRATION_STRATEGY.md).
4. Implement phase markdowns in ascending order. A phase is accepted only if its Definition of Done passes.

## Guardrails
- Scanning a file does not prove malware. AI hypotheses are not observed facts, and risk is separate from confidence.
- All APKs require authorized possession; never execute untrusted APKs on the developer workstation or unrestricted production network.
- A Docker-only host without emulator acceleration supports **static-only mode**, not a fake dynamic analysis claim.
- Official references: [OWASP MASTG](https://mas.owasp.org/MASTG/), [MobSF API](https://www.mobsf.live/api_docs), [DroidBot](https://github.com/honeynet/droidbot), [Android emulator acceleration](https://developer.android.com/studio/run/emulator-acceleration).
