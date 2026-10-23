# GARUD-AI Feature Inventory & Verification Matrix
**System Status:** Post-Phase 12 Master System Audit  
**Date:** 2026-10-23  
**Verified Platform Environment:** Windows 11 Enterprise (Host) + Docker Desktop (WSL2 Ubuntu 24.04 kernel) + Nginx Edge Proxy (`127.0.0.1:4173`)

---

## 1. Feature Inventory by Functional Domain

| Domain | Feature | Implemented Phase | Status | Verification Mechanism |
|---|---|---|---|---|
| **Platform & Identity** | Investigator Registration & Bootstrap CLI | Phase 01 | VERIFIED | `python -m api.app.auth.bootstrap` |
| | Argon2id Password Hashing & JWT Auth | Phase 01 / Phase 12 | VERIFIED | `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh` |
| | Cross-Tenant Data Isolation | Phase 01 / Phase 12 | VERIFIED | Row-level tenant filtering on cases/investigations |
| | Rate Limiting (Redis-backed token bucket) | Phase 01 / Phase 12 | VERIFIED | Redis sliding windows on auth & report generation |
| **Ingestion & Integrity** | Inert APK Intake & Multi-hash Verification | Phase 01 / Audit | VERIFIED | SHA-256, SHA-1, MD5 computed on stream intake |
| | Flexible Filename Validation | Audit Fix | VERIFIED | Regex `^[A-Za-z0-9][A-Za-z0-9._ ()[\]-]{0,127}\.apk$` |
| | Obfuscated/Packed APK Intake Resiliency | Audit Fix | VERIFIED | Deflate & stored validation; handles evasion packers |
| | MinIO S3 Object Encrypted Storage | Phase 01 / Phase 12 | VERIFIED | `infra-minio-1` quarantine & evidence storage |
| **Static Inspection** | AndroidManifest.xml Binary AXML Parsing | Phase 02 | VERIFIED | Androguard 4.1.4 AXML decoder + lxml extraction |
| | Component Inventory (Activities, Services, Receivers) | Phase 02 | VERIFIED | Exported status, permissions, intent-filter inspection |
| | Permission Severity & Dangerous Capability Rating | Phase 02 | VERIFIED | 5-level taxonomy classification |
| | Signing Certificate Fingerprints & Lineage | Phase 02 | VERIFIED | `apksigner` scheme verification (v1, v2, v3) |
| | JADX Decompilation & AST Code Scanning | Phase 03 | VERIFIED | Official JADX v1.5.3 AST pattern engine |
| | Software Composition (SBOM & OSV Advisories) | Phase 03 | VERIFIED | Package URL matching against local OSV vulnerability snapshot |
| | Evasion & Dynamic Loading Detection | Phase 03 | VERIFIED | Reflection, dex loading, and packer signature indicators |
| **Dynamic Telemetry** | Decoupled Sandbox Telemetry Runner | Phase 04 / Phase 05 | DOCUMENTED OFFLINE | Host Windows 11: `RUNNER_ENABLED=false` strictly preserved |
| | Fail-Closed Telemetry Fallback | Phase 04 / Phase 12 | VERIFIED | Documented as unobserved; no synthetic verdicts issued |
| **Threat Feeds & Intelligence** | MalwareBazaar, URLhaus, AbuseIPDB Integration | Phase 11 | VERIFIED | Threat indicator schema + hourly Celery Beat sync |
| | Offline Threat Indicator DB Fallback | Phase 11 | VERIFIED | High-speed exact hash & domain matching |
| | MITRE ATT&CK Mobile Matrix Mapping | Phase 06 / Phase 11 | VERIFIED | 12 Mobile tactics mapped to static & threat findings |
| | Deterministic Threat Scoring Engine | Phase 06 / Phase 11 | VERIFIED | 0–100 explainable score bounded by verified evidence |
| **Threat Memory & DNA** | 64-Dimensional Malware DNA Vector Bank | Phase 11 | VERIFIED | pgvector cosine similarity index |
| | Historical Specimen Comparison | Phase 11 | VERIFIED | Side-by-side component, permission & finding diff |
| | Memory Learning & Variant Finding Generator | Phase 11 | VERIFIED | Generates `KNOWN_VARIANT_DETECTED` findings |
| **AI Reasoning & Reporting** | Deterministic Safe Reasoner | Phase 08 / Phase 11 | VERIFIED | Evidence-grounded executive & technical synthesis |
| | Local LLM Integration (Ollama fallback) | Phase 08 / Phase 12 | VERIFIED | System prompt boundaries + strict injection guards |
| | Publication-Grade Forensic PDF Generation | Phase 11 / Audit | VERIFIED | ReportLab Platypus + embedded high-res brand logo |
| | Multi-Format Export (PDF, HTML, MD, JSON) | Phase 06 / Audit | VERIFIED | Authenticated binary & text downloads |
| | Export Dossier Modal & Header Action | Phase 11 / Audit | VERIFIED | `ReportExportModal.tsx` with Idempotency-Key |
| **Chain of Custody & Audit** | Cryptographic Ledger & Evidence Provenance | Phase 01 / Phase 12 | VERIFIED | Append-only audit log with SHA-256 evidence digests |

---

## 2. Windows 11 Host Execution Context & Boundaries
- **Host Operating System:** Windows 11 Enterprise (x64)
- **Container Engine:** Docker Desktop (WSL2 Ubuntu 24.04 Linux subsystem)
- **Dynamic Sandbox Runner Policy:** `RUNNER_ENABLED=false` (Production Host Boundary). The Linux KVM QEMU/Frida Android runner requires nested hardware virtualization (`/dev/kvm`). Under Windows 11 Docker Desktop, the engine operates in fail-closed static and threat-intelligence mode, explicitly stating unobserved runtime telemetry in reports rather than simulating results.

