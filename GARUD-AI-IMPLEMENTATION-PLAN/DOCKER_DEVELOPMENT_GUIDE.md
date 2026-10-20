# Docker-first Development and Deployment Guide

## Compose topology
`web` (Vite dev, multi-stage Nginx build prod), `proxy` (TLS prod), `api` (FastAPI), `worker-static`, `worker-intelligence`, `worker-report`, `postgres` (+ pgvector), `redis`, `minio`, optional `ollama` profile `ai`. Optional `runner-gateway` performs signed remote job dispatch but *does not* execute untrusted APK in core app network. Static analysis tools are installed in analysis worker image, running without root and with CPU/RAM/pids/time quotas. Sandbox is separately hosted Linux/KVM with ephemeral VM and strict egress.

## Network and volume rules
- `public-edge`: proxy and web only; `backend-private`: api, workers, database, Redis, MinIO; internal only. AI service private-only. Database and MinIO never expose public ports in production.
- Persistent named volumes `pgdata`, `minio-data`, `redis-data` if durability needed, `ollama-models`. Sample artifacts stored in isolated bucket and not mounted into web.
- All secret env vars loaded through `.env` for local development; production Compose uses external secret manager or mounted secrets; `.env` in `.gitignore`.
- Health/dependency order controlled by DB/Redis readiness and app retry/backoff, not startup sleep assumptions.

## Image guidelines
Multi-stage builds for frontend/backend; pin tested tags and digests, avoid latest, non-root runtime, read-only root FS when possible, dropped capabilities, `no-new-privileges`, resource quotas, dependency locks, vulnerability scanning and SBOMs. Health checks `/health`, `/ready`, postgres `pg_isready`, Redis `PING`, MinIO readiness endpoint. Separate migrations job runs once before API readiness.

## Recommended commands (plan — code is generated in development phases)
```bash
git clone <repository-url>
cd garud-ai
cp .env.example .env
docker compose --profile core config
docker compose --profile core up -d --build
docker compose ps
docker compose logs -f api
# AI extension only after model download
# docker compose --profile ai up -d
# Shutdown
docker compose down
```
Notes: `<repository-url>` is an intentionally user-supplied repository URL, not an existing GARUD-AI host. Environment variable values are never committed. First run executes migrations and creates a development investigator via explicit bootstrap command; no universal/default password.

## Sandbox reality check
Google's Android emulator container instructions require Linux KVM, not standard Docker Desktop on Windows/macOS. Choose: hardened separate Linux workstation or Linux bare-metal/VM with nested virtualization. Verify `emulator -accel-check`, `/dev/kvm` ACLs, device image download, architecture, isolated virtual network, no unrestricted internet. Remote runner uses API-signed lease, no direct SQL access, upload token scoped to case artifacts, reset emulator per job. For unsupported hosts, show static-only rather than fabricate dynamic output.

## Dev/prod differences
Development uses localhost reverse proxy, hot reload Vite/API, restricted fixture dataset, self-issued cert optional. Production uses externally managed TLS, hardened domains, network isolation, secret manager, secure cookie/token policy, audit retention, routine backups and restore drills. CI executes Compose build, lint/type-check, migrations, contract tests, fixture smoke suite and dependency scan; full Android tests gated on KVM-enabled runner.

## Suggested hardware (estimates; benchmark before purchasing)
Core-only: modern x86_64 CPU, 16 GB RAM and ~30 GB free for source/images/test APKs; with local LLM and one emulator: 32 GB+ RAM, virtualization enabled, 100 GB+ disk strongly preferable; GPU optional for faster LLM. Exact capacity depends heavily on emulator image, APK size and chosen model. Document known good host measurements at release.
