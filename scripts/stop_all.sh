#!/usr/bin/env bash
# ==============================================================================
# NetSentinel — Stop Next.js Services
# Terminates Next.js service cleanly and frees port 8000.
# ==============================================================================

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo -e "${BOLD}${CYAN}=== Stopping NetSentinel Services ===${NC}"

if [ -f "$ROOT_DIR/.netsentinel.pid" ]; then
    PID=$(cat "$ROOT_DIR/.netsentinel.pid" 2>/dev/null)
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
        echo -e "${YELLOW}[*] Stopping NetSentinel Next.js service (PID $PID)...${NC}"
        kill "$PID" 2>/dev/null || true
    fi
    rm -f "$ROOT_DIR/.netsentinel.pid"
fi

rm -f "$ROOT_DIR/.netsentinel_backend.pid" "$ROOT_DIR/.netsentinel_frontend.pid"

if command -v fuser >/dev/null 2>&1; then
    fuser -k 8000/tcp >/dev/null 2>&1 || true
    fuser -k 5173/tcp >/dev/null 2>&1 || true
elif command -v lsof >/dev/null 2>&1; then
    PIDS=$(lsof -ti :8000,5173 2>/dev/null || true)
    if [ -n "$PIDS" ]; then
        kill -9 $PIDS >/dev/null 2>&1 || true
    fi
fi

sleep 0.5
echo -e "${GREEN}[✓] Port 8000 is free. All NetSentinel services stopped.${NC}"
