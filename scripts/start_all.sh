#!/usr/bin/env bash
# ==============================================================================
# NetSentinel — Next.js TypeScript SOC & Traffic Monitor Runner
# Unified single-service Next.js Full-Stack Architecture (E1-E4)
#
# Usage:
#   ./start.sh              # Run in foreground (Ctrl+C to stop)
#   ./start.sh --background # Run in background (stop with ./stop.sh)
# ==============================================================================
set -e

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ -d "$ROOT_DIR/.node/bin" ]; then
    export PATH="$ROOT_DIR/.node/bin:$PATH"
elif [ -d "/home/dardmaan/.nodejs/bin" ]; then
    export PATH="/home/dardmaan/.nodejs/bin:$PATH"
elif [ -d "$HOME/.nodejs/bin" ]; then
    export PATH="$HOME/.nodejs/bin:$PATH"
fi

mkdir -p "$ROOT_DIR/logs"

# Ensure TypeScript build is up to date
./node_modules/.bin/tsc -p tsconfig.build.json

# Cleanup stale port 8000
if command -v fuser >/dev/null 2>&1; then
    fuser -k 8000/tcp >/dev/null 2>&1 || true
fi

print_banner() {
    echo -e "${BOLD}${CYAN}================================================================${NC}"
    echo -e "${BOLD}${CYAN}     NetSentinel — Next.js TypeScript SOC Gateway (E1-E4)       ${NC}"
    echo -e "${BOLD}${CYAN}================================================================${NC}"
    echo -e "  ${GREEN}●${NC} ${BOLD}Web Dashboard:${NC}        ${CYAN}http://127.0.0.1:8000${NC}"
    echo -e "  ${GREEN}●${NC} ${BOLD}REST API Endpoints:${NC}   ${CYAN}http://127.0.0.1:8000/api${NC}"
    echo -e "  ${GREEN}●${NC} ${BOLD}Health Check:${NC}         ${CYAN}http://127.0.0.1:8000/api/health${NC}"
    echo -e "  ${GREEN}●${NC} ${BOLD}Architecture:${NC}         ${CYAN}E1 (Networks) -> E2 (OS CircularQueue) -> E3 (DSA) -> E4 (DBMS)${NC}"
    echo -e "${BOLD}${CYAN}================================================================${NC}"
}

print_banner

if [[ "$1" == "--daemon" || "$1" == "-d" || "$1" == "--background" ]]; then
    echo -e "${YELLOW}[*] Launching NetSentinel Next.js service in background...${NC}"
    NODE_PATH="./node_modules" node node_modules/next/dist/bin/next start -p 8000 > "$ROOT_DIR/logs/next.log" 2>&1 &
    NODE_PATH="./node_modules" node node_modules/next/dist/bin/next start -p 8000 -H 127.0.0.1 > "$ROOT_DIR/logs/next.log" 2>&1 &
    PID=$!
    echo "$PID" > "$ROOT_DIR/.netsentinel.pid"
    echo -e "${GREEN}[✓] NetSentinel running in background! (PID: ${PID})${NC}"
    echo -e "    Logs: logs/next.log | Stop with: ./stop.sh"
    exit 0
fi

# Foreground mode
NODE_PATH="./node_modules" exec node node_modules/next/dist/bin/next start -p 8000
NODE_PATH="./node_modules" exec node node_modules/next/dist/bin/next start -p 8000 -H 127.0.0.1
