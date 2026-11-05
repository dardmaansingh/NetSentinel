#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DIR/frontend"

if [ -d "$DIR/../.node/bin" ]; then
    export PATH="$DIR/../.node/bin:$PATH"
elif [ -d "/home/dardmaan/.nodejs/bin" ]; then
    export PATH="/home/dardmaan/.nodejs/bin:$PATH"
elif [ -d "$HOME/.nodejs/bin" ]; then
    export PATH="$HOME/.nodejs/bin:$PATH"
fi

echo "=== Starting NetSentinel Vite React Frontend ==="
exec npm run dev -- --host 127.0.0.1 --port 5173
