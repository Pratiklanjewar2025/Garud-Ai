# Technology Decisions and Alternatives

| Concern | Selected | Why | Not selected now |
|---|---|---|---|
| Frontend | React 19-compatible + TypeScript + Vite | Fast iteration and strong visualization ecosystem | Next.js SSR overhead for dashboard-only prototype |
| Components | Tailwind + accessible Radix primitives; Motion for measured transitions | Theme consistency, keyboard support | Heavy generic dashboard templates |
| State | TanStack Query + React Router, lightweight Zustand UI state | Query caching and async stage updates | Cross-app Redux boilerplate |
| Visualization | React Flow UI state graph, Cytoscape.js campaign network, Recharts metrics | Appropriate data-specialized interaction | Animated decorative 3D globe |
| API | FastAPI + Pydantic v2 | Python tooling adjacent to APK/AI analysis | Separate Java backend without need |
| Jobs | Celery + Redis | Retry and worker separation | Kubernetes for first demo |
| Persistence | PostgreSQL + pgvector | Combined transactional/vector storage | Extra graph and vector servers initially |
| Artifact storage | MinIO locally (S3 interface) | Integrity and object retention | Storing binaries in SQL |
| Static analysis | Androguard + JADX + Apktool + apksigner, optional MobSF API adapter | Structured metadata plus code/resource verification | Rewriting existing Android reverse-engineering tools |
| Sandbox | Android emulator on separate Linux/KVM runner | Reproducible dynamic observation and hardware constraints | Untrusted app in app-api Docker container |
| UI exploration | UIAutomator2 + model-guided graph inspired by DroidBot | Captures UI transition graph | Unrestricted LLM tapping |
| Local model | Ollama, tested model size based on VRAM/RAM | Offline and privacy-minded demo | Mandatory paid cloud LLM |
| Agents | LangGraph read-only tool nodes | Explicit graph control and provenance | One freeform super-agent |
| Risk | Versioned deterministic rules/weights calibrated using evaluation corpus | Reproducibility | LLM-generated score |
| Relationship graph | PostgreSQL edges and recursive queries; optional Neo4j adoption trigger | Fewer infra dependencies | Neo4j as unconditional startup requirement |
| Threat intel | Versioned curated feed plus optional external adapters | Offline/demo resilience | Blind external API dependencies |

## Evaluation before locking versions
Pin exact tested versions in phase 00 lock files/Compose digest, audit licenses and platform compatibility. OSV query for verified PURL/versions; NVD secondary, cannot assume version from opaque native binary. OWASP MASTG informs rule and test taxonomy. MobSF exposes static/dynamic analysis, JSON/PDF reporting and comparison APIs; prioritize GARUD-AI added value in evidence correlation rather than duplicate functionality.

## Conditional decisions
- Use Neo4j if query profiling shows unacceptable PostgreSQL graph performance or graph complexity exceeds a few hops; preserve repository interface to migrate later.
- Use Qdrant only if pgvector recall/latency evidence warrants additional service; do not add both FAISS and Chroma unnecessarily.
- Use separate GPU model endpoint only if local Ollama model quality and inference latency measured insufficient; deterministic application remains operable without it.
- VM alternatives for non-Linux developers: connect to authorized remote Linux/KVM runner. Windows Docker Desktop is not a substitute for KVM-only emulator container. Static-only fallback must be labeled.
