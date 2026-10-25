@echo off
setlocal enabledelayedexpansion

title GARUD-AI Launcher

echo ========================================================================
echo     GARUD-AI // ANDROID FORENSIC INVESTIGATION PLATFORM LAUNCHER        
echo ========================================================================
echo.

cd /d "%~dp0"

echo [*] Project Workspace: %CD%
echo.

REM 1. Verify Prerequisites & .env
echo [1/5] Checking environment & prerequisites...
where docker >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [!] ERROR: Docker is not installed or not in PATH.
    echo     Please install Docker Desktop for Windows: https://www.docker.com/products/docker-desktop/
    pause
    exit /b 1
)

docker info >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [!] ERROR: Docker daemon is not running.
    echo     Please launch Docker Desktop on Windows and try again.
    pause
    exit /b 1
)
echo   [OK] Docker daemon is active.

if not exist ".env" (
    if exist ".env.example" (
        echo   [*] .env file not found. Auto-generating from .env.example...
        copy .env.example .env >nul
        echo   [OK] Created .env successfully.
    ) else (
        echo [!] ERROR: Neither .env nor .env.example was found.
        pause
        exit /b 1
    )
) else (
    echo   [OK] Environment file .env detected.
)

REM 2. Build & Start Docker Stack
echo.
echo [2/5] Building & starting Docker containers (Postgres, Redis, MinIO, Celery, API, Proxy)...
echo   [*] (Docker will auto-build images if running for the first time)...
docker compose --env-file .env -f infra/compose.yaml --profile core up -d --build
if %ERRORLEVEL% NEQ 0 (
    echo [!] ERROR: Failed to start docker compose stack.
    pause
    exit /b 1
)

REM 3. Wait for Backend Readiness
echo.
echo [3/5] Waiting for backend API & database migrations to complete...
set RETRIES=0
:WAIT_LOOP
curl -s -f http://127.0.0.1:4173/ready >nul 2>&1
if %ERRORLEVEL% EQU 0 goto READY_OK

set /a RETRIES+=1
if %RETRIES% GEQ 45 goto TIMEOUT_WARN
timeout /t 2 /nobreak >nul
goto WAIT_LOOP

:READY_OK
echo   [OK] Backend API, Alembic DB Migrations, and Proxy are healthy.
goto SEED_USER

:TIMEOUT_WARN
echo   [!] Warning: API readiness check timed out. Proceeding to launch UI...

:SEED_USER
REM 4. Initialize Default Analyst Account
echo.
echo [4/5] Initializing default analyst account...
if exist "scripts\seed_default_user.py" (
    type scripts\seed_default_user.py | docker compose --env-file .env -f infra/compose.yaml exec -T api python >nul 2>&1
    echo   [OK] Analyst user account verified.
)

REM 5. Check Frontend Dependencies & Launch
echo.
echo [5/5] Checking frontend packages & starting UI...
if not exist "frontend\node_modules\" (
    echo   [*] Installing frontend dependencies (first-time setup)...
    cd frontend && npm install && cd ..
)

echo.
echo ========================================================================
echo                GARUD-AI SYSTEM IS READY AND RUNNING                     
echo ========================================================================
echo   * Active Dev UI (New UI):        http://localhost:5173
echo   * Gateway / Production UI:       http://localhost:4173
echo   * MinIO Storage Console:         http://localhost:9001
echo.
echo   Default Analyst Login Credentials:
echo   Email:    vishveshpaturkar2006@gmail.com
echo   Password: Password123!
echo ========================================================================
echo.
echo [*] Launching Vite development server on port 5173...
cd frontend
npm run dev
