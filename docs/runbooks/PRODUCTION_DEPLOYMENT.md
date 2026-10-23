# GARUD-AI Production Deployment Guide

This runbook outlines the deployment architecture, configuration steps, and operational procedures for running GARUD-AI in production environments.

---

## 1. Architecture Topology

```mermaid
flowchart TD
    Client["Analyst / Investigator Browser"] -->|HTTPS :8443 / :443| Proxy["Nginx Reverse Proxy (proxy.prod.conf)"]
    
    subgraph Edge["Edge Layer (public-edge network)"]
        Proxy -->|HTTP :8080| Web["React/Vite UI Container (web)"]
    end
    
    subgraph Internal["Secure Enclave (backend-private internal network)"]
        Proxy -->|HTTP :8000| API["FastAPI Application (api)"]
        API -->|SQL :5432| DB[("PostgreSQL 17 + pgvector (postgres)")]
        API -->|RESP :6379| Redis[("Redis 7.4 In-Memory Broker")]
        API -->|S3 REST :9000| MinIO[("MinIO Encrypted Object Store")]
        
        Redis --> Worker["Celery Analysis Worker (worker)"]
        Redis --> Beat["Celery Beat Task Scheduler (beat)"]
        
        Worker --> DB
        Worker --> MinIO
        Beat --> Redis
    end
    
    subgraph Segregated["Segregated Hardware Host (Optional Dynamic Runner)"]
        KVM["Isolated Linux/KVM Host (runner)"] -.->|mTLS Gateway| API
    end
```

---

## 2. Infrastructure Requirements

| Component | Minimum Specification | Recommended Specification |
|---|---|---|
| **CPU** | 4 Cores (x86_64) | 8+ Cores (x86_64) |
| **RAM** | 8 GB System Memory | 16–32 GB System Memory |
| **Disk** | 50 GB NVMe / SSD | 150+ GB Fast Storage |
| **OS** | Linux (Ubuntu 22.04/24.04 LTS) or Windows 11 with WSL2 | Ubuntu 24.04 LTS Server |
| **Docker Engine** | 24.0+ with Compose v2 | 26.0+ with Compose v2 |

---

## 3. Production Deployment Step-by-Step

### Step 1: Clone Repository & Prepare Directory
```bash
git clone <repository_url> /opt/garud-ai
cd /opt/garud-ai
```

### Step 2: Generate Production Secrets (`.env`)
Never commit or share `.env`. Generate cryptographically secure secrets:
```bash
# Generate 32-byte artifact encryption key (Base64)
python -c "import os, base64; print('ARTIFACT_ENCRYPTION_KEY=' + base64.b64encode(os.urandom(32)).decode())" >> .env

# Generate 32+ character JWT signing key
python -c "import secrets; print('JWT_SIGNING_KEY=' + secrets.token_urlsafe(32))" >> .env

# Generate database and service passwords
python -c "import secrets; print('POSTGRES_PASSWORD=' + secrets.token_urlsafe(24))" >> .env
python -c "import secrets; print('REDIS_PASSWORD=' + secrets.token_urlsafe(24))" >> .env
python -c "import secrets; print('MINIO_ROOT_USER=garud_admin')" >> .env
python -c "import secrets; print('MINIO_ROOT_PASSWORD=' + secrets.token_urlsafe(24))" >> .env
python -c "import secrets; print('MINIO_APP_ACCESS_KEY=garud_app')" >> .env
python -c "import secrets; print('MINIO_APP_SECRET_KEY=' + secrets.token_urlsafe(24))" >> .env

# Preserve Windows/enclave runner safety
echo "RUNNER_ENABLED=false" >> .env
echo "MAX_APK_BYTES=26214400" >> .env
```

### Step 3: Install TLS Certificates
Mount valid TLS certificates into the proxy container:
```bash
mkdir -p infra/certs
# Copy your trusted certificates
cp /etc/letsencrypt/live/garud.domain/fullchain.pem infra/certs/fullchain.pem
cp /etc/letsencrypt/live/garud.domain/privkey.pem infra/certs/privkey.pem
chmod 600 infra/certs/privkey.pem
```

### Step 4: Validate Compose Configuration
Verify production overlay validity before starting:
```bash
docker compose -f infra/compose.yaml -f infra/compose.prod.yaml --profile core --env-file .env config
```

### Step 5: Build and Launch Production Stack
```bash
docker compose -f infra/compose.yaml -f infra/compose.prod.yaml --profile core --env-file .env up -d --build
```

### Step 6: Verify Service Health & Readiness
```bash
# Check container states
docker compose -f infra/compose.yaml -f infra/compose.prod.yaml ps

# Verify API and Database Readiness endpoint
curl -f http://127.0.0.1:4173/ready
```

---

## 4. Production Security Hardening

1. **Least Privilege Container Security:**
   - All core containers run with `read_only: true`.
   - All Linux capabilities dropped (`cap_drop: [ALL]`).
   - `security_opt: [no-new-privileges:true]` enforced across all services.
   - Nginx proxy runs as unprivileged user `nginx`.
2. **Network Segregation:**
   - The `backend-private` network has `internal: true`, completely isolating database, Redis, MinIO, and Celery workers from the external internet.
   - Only `proxy` and `web` bridge to the `public-edge` network.
3. **HTTP Security Headers:**
   - Enforced in `infra/proxy.prod.conf`: HSTS (`max-age=31536000`), CSP (`frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
4. **Rate Limiting:**
   - Enforced at proxy level via `limit_req_zone` (30 requests/sec with burst buffer of 20).

