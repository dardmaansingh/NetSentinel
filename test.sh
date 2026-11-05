#!/usr/bin/env bash
# ==============================================================================
# NetSentinel — Run Automated Test Suite
# Runs the JavaScript Node.js test runner covering E1-E4, Database, and REST API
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
echo "  NetSentinel — Running Automated JavaScript Test Suite         "
echo "================================================================"

exec node --test tests/test_engines.test.js tests/test_api.test.js "$@"
