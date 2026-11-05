#!/usr/bin/env bash
# ==============================================================================
# NetSentinel — Automated One-Step Setup & Dependency Installer
# Sets up JavaScript/Node environment, installs dependencies,
# seeds the database, and ingests the compressed IEEE 802.11 & security logs.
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

echo -e "${BOLD}${CYAN}================================================================${NC}"
echo -e "${BOLD}${CYAN}           NetSentinel — One-Step Environment Setup             ${NC}"
echo -e "${BOLD}${CYAN}================================================================${NC}"

# 1. PATH setup for Node & npm
if [ -d "$ROOT_DIR/.node/bin" ]; then
    export PATH="$ROOT_DIR/.node/bin:$PATH"
elif [ -d "/home/dardmaan/.nodejs/bin" ]; then
    export PATH="/home/dardmaan/.nodejs/bin:$PATH"
elif [ -d "$HOME/.nodejs/bin" ]; then
    export PATH="$HOME/.nodejs/bin:$PATH"
fi

if ! command -v node >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] node is required but not installed or found in PATH.${NC}" >&2
    exit 1
fi
echo -e "${GREEN}[1/4] Node.js runtime found:${NC} $(node -v) | $(npm -v)"

# 2. Root dependencies
echo -e "${YELLOW}[2/4] Verifying root backend packages...${NC}"
if [ ! -d "$ROOT_DIR/node_modules/express" ]; then
    npm install --silent
fi
echo -e "${GREEN}[✓] Backend packages verified.${NC}"

# 3. Frontend dependencies
echo -e "\n${YELLOW}[3/4] Verifying React frontend dependencies...${NC}"
if [ ! -d "$ROOT_DIR/frontend/node_modules" ]; then
    (cd "$ROOT_DIR/frontend" && npm install --silent)
fi
echo -e "${GREEN}[✓] Frontend dependencies verified.${NC}"

# 4. Database schema, seed data & sample log ingestion
echo -e "\n${YELLOW}[4/4] Initializing database schema & ingesting wireless sample logs...${NC}"
node "$ROOT_DIR/backend/database/seed.js"
node "$ROOT_DIR/backend/database/ingest-samples.js"
echo -e "${GREEN}[✓] Database models initialized and sample logs ingested.${NC}"

echo -e "\n${BOLD}${GREEN}================================================================${NC}"
echo -e "${BOLD}${GREEN}        NetSentinel setup is complete and ready to run!        ${NC}"
echo -e "${BOLD}${GREEN}================================================================${NC}"
echo -e "  To start the application, simply run:  ${BOLD}${CYAN}./start.sh${NC}"
echo -e "  Or to run in background:              ${BOLD}${CYAN}./start.sh --background${NC}"
echo -e "  To test the system:                   ${BOLD}${CYAN}./test.sh${NC}"
echo -e "  To stop anytime:                      ${BOLD}${CYAN}./stop.sh${NC}\n"
