#!/usr/bin/env bash
# ==============================================================================
# NetSentinel — Automated Setup (Next.js TypeScript Full-Stack)
# Sets up Next.js TypeScript environment, seeds 3NF DB, ingests sample logs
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
echo -e "${BOLD}${CYAN}      NetSentinel — Next.js TypeScript Environment Setup        ${NC}"
echo -e "${BOLD}${CYAN}================================================================${NC}"

if [ -d "$ROOT_DIR/.node/bin" ]; then
    export PATH="$ROOT_DIR/.node/bin:$PATH"
elif [ -d "/home/dardmaan/.nodejs/bin" ]; then
    export PATH="/home/dardmaan/.nodejs/bin:$PATH"
elif [ -d "$HOME/.nodejs/bin" ]; then
    export PATH="$HOME/.nodejs/bin:$PATH"
fi

echo -e "${GREEN}[1/4] Node.js runtime:${NC} $(node -v) | $(npm -v)"

# 2. Compile TypeScript
echo -e "${YELLOW}[2/4] Compiling TypeScript Engine pipeline...${NC}"
./node_modules/.bin/tsc -p tsconfig.build.json
echo -e "${GREEN}[✓] TypeScript compilation complete.${NC}"

# 3. Seed database & Ingest sample logs through Circular Queue
echo -e "${YELLOW}[3/4] Ingesting sample logs via E1-E4 Circular Queue pipeline...${NC}"
node -e "require('./dist/src/database/ingest').runIngestionPipeline()"
echo -e "${GREEN}[✓] Ingestion complete.${NC}"

# 4. Next.js Production Build
echo -e "${YELLOW}[4/4] Building Next.js production bundle...${NC}"
NODE_PATH="./node_modules" node node_modules/next/dist/bin/next build
echo -e "${GREEN}[✓] Next.js build complete.${NC}"

echo -e "\n${BOLD}${GREEN}================================================================${NC}"
echo -e "${BOLD}${GREEN}        NetSentinel setup is complete and ready to run!        ${NC}"
echo -e "${BOLD}${GREEN}================================================================${NC}"
echo -e "  To start the application, simply run:  ${BOLD}${CYAN}./start.sh${NC}"
echo -e "  Or to run in background:              ${BOLD}${CYAN}./start.sh --background${NC}"
echo -e "  To test the system:                   ${BOLD}${CYAN}./test.sh${NC}"
echo -e "  To stop anytime:                      ${BOLD}${CYAN}./stop.sh${NC}\n"
