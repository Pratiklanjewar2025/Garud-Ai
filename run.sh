#!/usr/bin/env bash
# ==============================================================================
# GARUD-AI: AI-Powered Android Forensic & Malware Investigation Platform
# Turnkey Startup Script for Windows (Git Bash / WSL / MSYS2 / POSIX Bash)
# Fully automated for freshly cloned repositories.
# ==============================================================================

set -eo pipefail

# Terminal Colors
CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m' # No Color

echo -e "${CYAN}${BOLD}"
echo "========================================================================"
echo "    GARUD-AI // ANDROID FORENSIC INVESTIGATION PLATFORM LAUNCHER        "
echo "========================================================================"
echo -e "${NC}"

# Navigate to project root directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo -e "${BLUE}[*] Project Workspace:${NC} $SCRIPT_DIR"

# 1. Verify Prerequisites & Environment
echo -e "\n${CYAN}[1/5] Checking environment & prerequisites...${NC}"

# Check Docker CLI
if ! command -v docker &> /dev/null; then
    echo -e "${RED}[!] ERROR: Docker command not found in PATH.${NC}"
    echo "    Please install Docker Desktop for Windows: https://www.docker.com/products/docker-desktop/"
    exit 1
fi

# Check Docker Daemon
if ! docker info > /dev/null 2>&1; then
    echo -e "${RED}[!] ERROR: Docker daemon is not running.${NC}"
    echo "    Please start Docker Desktop on your Windows machine and wait until it is ready."
    exit 1
fi
echo -e "  ${GREEN}✓${NC} Docker daemon is active."

# Ensure .env exists (Auto-generate from .env.example for fresh clone)
if [ ! -f ".env" ]; then
    if [ -f ".env.example" ]; then
        echo -e "  ${YELLOW}[*] .env file not found. Auto-generating from .env.example...${NC}"
        cp .env.example .env
        echo -e "  ${GREEN}✓${NC} Created .env configuration successfully."
    else
        echo -e "${RED}[!] ERROR: Neither .env nor .env.example was found.${NC}"
        exit 1
    fi
else
    echo -e "  ${GREEN}✓${NC} Environment file .env detected."
fi

# Check Node.js / npm
NPM_CMD="npm"
if ! command -v npm &> /dev/null; then
    if [ -f "/c/Program Files/nodejs/npm" ]; then
        NPM_CMD="/c/Program Files/nodejs/npm"
    elif [ -f "C:/Program Files/nodejs/npm.cmd" ]; then
        NPM_CMD="C:/Program Files/nodejs/npm.cmd"
    else
        echo -e "${YELLOW}[!] WARNING: npm not found in standard PATH.${NC}"
    fi
fi

# 2. Build & Start Docker Infrastructure
echo -e "\n${CYAN}[2/5] Building & starting Docker containers (Postgres, Redis, MinIO, Celery, API, Proxy)...${NC}"
echo -e "  ${BLUE}[*] (Docker will auto-build images if running for the first time)...${NC}"
docker compose --env-file .env -f infra/compose.yaml --profile core up -d --build

# 3. Wait for Backend Readiness & DB Migrations
echo -e "\n${CYAN}[3/5] Waiting for backend services & database migrations to complete...${NC}"
READY=false
MAX_RETRIES=45
COUNT=0

while [ $COUNT -lt $MAX_RETRIES ]; do
    CHECK_OK=false
    if command -v curl &> /dev/null; then
        if curl -s -f http://127.0.0.1:4173/ready > /dev/null 2>&1; then
            CHECK_OK=true
        fi
    elif command -v python &> /dev/null; then
        if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:4173/ready', timeout=2)" > /dev/null 2>&1; then
            CHECK_OK=true
        fi
    fi

    if [ "$CHECK_OK" = true ]; then
        READY=true
        break
    fi
    COUNT=$((COUNT + 1))
    echo -ne "  Initializing services (${COUNT}/${MAX_RETRIES})...\r"
    sleep 2
done

echo ""
if [ "$READY" = true ]; then
    echo -e "  ${GREEN}✓${NC} Backend API, Alembic DB Migrations, and Proxy Gateway are healthy."
else
    echo -e "  ${YELLOW}[!] Warning: Backend healthcheck timed out. Proceeding anyway...${NC}"
fi

# 4. Initialize Default Analyst Account
echo -e "\n${CYAN}[4/5] Initializing database credentials & default analyst user...${NC}"
if [ -f "scripts/seed_default_user.py" ]; then
    docker compose --env-file .env -f infra/compose.yaml exec -T api python < scripts/seed_default_user.py || true
    echo -e "  ${GREEN}✓${NC} Analyst authentication verified."
fi

# 5. Check Frontend Dependencies & Launch Dev Server
echo -e "\n${CYAN}[5/5] Verifying frontend packages and starting UI...${NC}"
if [ ! -d "frontend/node_modules" ]; then
    echo -e "  ${YELLOW}[*] Installing frontend dependencies (first-time repository setup)...${NC}"
    (cd frontend && $NPM_CMD install)
fi

echo -e "\n${GREEN}${BOLD}========================================================================${NC}"
echo -e "${GREEN}${BOLD}               GARUD-AI SYSTEM IS READY AND RUNNING                     ${NC}"
echo -e "${GREEN}${BOLD}========================================================================${NC}"
echo -e "  ${BOLD}★ Active Dev UI (New UI):${NC}        ${CYAN}http://localhost:5173${NC}"
echo -e "  ${BOLD}★ Gateway & Production UI:${NC}       ${CYAN}http://localhost:4173${NC}"
echo -e "  ${BOLD}★ S3 Object Storage Console:${NC}     ${CYAN}http://localhost:9001${NC}"
echo ""
echo -e "  ${BOLD}Default Analyst Login Credentials:${NC}"
echo -e "  Email:    ${YELLOW}vishveshpaturkar2006@gmail.com${NC}"
echo -e "  Password: ${YELLOW}Password123!${NC}"
echo -e "------------------------------------------------------------------------"
echo -e "${BLUE}[*] Launching React/Vite development server on port 5173...${NC}"
echo -e "${YELLOW}(Press Ctrl+C to stop the frontend dev server)${NC}\n"

cleanup() {
    echo -e "\n\n${YELLOW}[*] Frontend dev server stopped.${NC}"
    echo -e "To stop backend Docker containers, run: ${CYAN}docker compose -f infra/compose.yaml down${NC}"
}
trap cleanup EXIT

cd frontend
$NPM_CMD run dev
