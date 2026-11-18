#!/usr/bin/env bash
# ==============================================================================
# NetSentinel — Run Automated Test Suite (Next.js TypeScript Full-Stack)
# Covers: E1 (Networks), E2 (Operating Systems), E3 (DSA/DAA), E4 (DBMS)
# ==============================================================================
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

if [ -d "$DIR/.node/bin" ]; then
    export PATH="$DIR/.node/bin:$PATH"
elif [ -d "/home/dardmaan/.nodejs/bin" ]; then
    export PATH="/home/dardmaan/.nodejs/bin:$PATH"
elif [ -d "$HOME/.nodejs/bin" ]; then
    export PATH="$HOME/.nodejs/bin:$PATH"
fi

echo "================================================================"
echo "  NetSentinel — Running Next.js TypeScript Test Suite (E1-E4)  "
echo "================================================================"

./node_modules/.bin/tsc -p tsconfig.build.json
exec node tests/test_next_engines.test.js "$@"
