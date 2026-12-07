# ==============================================================================
# GARUD-AI: AI-Powered Android Forensic Platform Startup Script (PowerShell)
# Fully automated for freshly cloned repositories on Windows.
# ==============================================================================

$ErrorActionPreference = "Stop"

Write-Host "`n========================================================================" -ForegroundColor Cyan
Write-Host "    GARUD-AI // ANDROID FORENSIC INVESTIGATION PLATFORM LAUNCHER        " -ForegroundColor Cyan
Write-Host "========================================================================`n" -ForegroundColor Cyan

$WorkspaceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $WorkspaceRoot

Write-Host "[*] Project Workspace: $WorkspaceRoot" -ForegroundColor DarkGray

# 1. Environment & Prerequisites Check
Write-Host "`n[1/5] Checking environment & prerequisites..." -ForegroundColor Cyan
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "[!] ERROR: Docker command not found. Please install Docker Desktop." -ForegroundColor Red
    exit 1
}

# Safely check Docker daemon without PowerShell 2>&1 converting harmless stderr warnings into fatal errors
& {
    $ErrorActionPreference = "SilentlyContinue"
    docker info 2>&1 | Out-Null
}
if ($LASTEXITCODE -ne 0) {
    Write-Host "[!] ERROR: Docker daemon is not running. Please start Docker Desktop on Windows." -ForegroundColor Red
    exit 1
} else {
    Write-Host "  [OK] Docker daemon is active." -ForegroundColor Green
}

if (-not (Test-Path "$WorkspaceRoot\.env")) {
    if (Test-Path "$WorkspaceRoot\.env.example") {
        Write-Host "  [*] .env file not found. Auto-generating from .env.example..." -ForegroundColor Yellow
        Copy-Item "$WorkspaceRoot\.env.example" "$WorkspaceRoot\.env"
        Write-Host "  [OK] Created .env successfully." -ForegroundColor Green
    } else {
        Write-Host "[!] ERROR: Neither .env nor .env.example was found." -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "  [OK] Environment file .env detected." -ForegroundColor Green
}

# 2. Build & Start Docker Stack
Write-Host "`n[2/5] Starting Docker infrastructure (Postgres, Redis, MinIO, Celery, API, Proxy)..." -ForegroundColor Cyan
Write-Host "  [*] (Docker will auto-build images if running for the first time)..." -ForegroundColor DarkGray
docker compose --env-file .env -f infra/compose.yaml --profile core up -d
if ($LASTEXITCODE -ne 0) {
    Write-Host "  [*] Retrying with sequential build to avoid BuildKit resource limits..." -ForegroundColor Yellow
    docker compose --env-file .env -f infra/compose.yaml build api
    docker compose --env-file .env -f infra/compose.yaml build web
    docker compose --env-file .env -f infra/compose.yaml --profile core up -d
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] ERROR: Failed to start docker compose stack." -ForegroundColor Red
        exit 1
    }
}

# 3. Wait for Backend Readiness & Migrations
Write-Host "`n[3/5] Waiting for backend services & database migrations to complete..." -ForegroundColor Cyan
$ready = $false
for ($i = 1; $i -le 45; $i++) {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:4173/ready" -Method Get -TimeoutSec 2 -ErrorAction Stop
        if ($resp.data.status -eq "ready") {
            $ready = $true
            break
        }
    } catch {
        Write-Host -NoNewline "."
        Start-Sleep -Seconds 2
    }
}

Write-Host ""
if ($ready) {
    Write-Host "  [OK] Backend API, Alembic DB Migrations, and Proxy Gateway are healthy." -ForegroundColor Green
} else {
    Write-Host "  (!) Warning: Backend healthcheck timed out. Proceeding anyway..." -ForegroundColor Yellow
}

# 4. Initialize Default Analyst Account
Write-Host "`n[4/5] Initializing default analyst account..." -ForegroundColor Cyan
if (Test-Path "$WorkspaceRoot\scripts\seed_default_user.py") {
    try {
        & {
            $ErrorActionPreference = "SilentlyContinue"
            Get-Content "$WorkspaceRoot\scripts\seed_default_user.py" | docker compose --env-file .env -f infra/compose.yaml exec -T api python 2>&1 | Out-Null
        }
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  [OK] Analyst user account verified." -ForegroundColor Green
        } else {
            Write-Host "  (!) Notice: Could not seed user automatically." -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "  (!) Notice: Could not seed user automatically." -ForegroundColor DarkGray
    }
}

# 5. Check Frontend Dependencies & Launch
Write-Host "`n[5/5] Checking frontend packages & starting UI..." -ForegroundColor Cyan
if (-not (Test-Path "$WorkspaceRoot\frontend\node_modules")) {
    Write-Host "  [*] Installing frontend dependencies (first-time setup)..." -ForegroundColor Yellow
    Push-Location "$WorkspaceRoot\frontend"
    npm install
    Pop-Location
}

Write-Host "`n========================================================================" -ForegroundColor Green
Write-Host "               GARUD-AI SYSTEM IS READY AND RUNNING                     " -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Green
Write-Host "  * Active Dev UI (New UI):        http://localhost:5173" -ForegroundColor White
Write-Host "  * Gateway & Production UI:       http://localhost:4173" -ForegroundColor White
Write-Host "  * MinIO Storage Console:         http://localhost:9001" -ForegroundColor White
Write-Host ""
Write-Host "  Default Analyst Credentials:" -ForegroundColor DarkCyan
Write-Host "  Email:    vishveshpaturkar2006@gmail.com" -ForegroundColor Yellow
Write-Host "  Password: Password123!" -ForegroundColor Yellow
Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "[*] Launching React/Vite development server on port 5173...`n" -ForegroundColor Cyan

Set-Location "$WorkspaceRoot\frontend"
npm run dev
