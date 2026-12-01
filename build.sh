#!/bin/sh
# Build all rektor87 binaries into ./bin/
# Usage: ./build.sh  (run from the repo root)
# The client needs a C compiler and the raylib system libraries;
# the server and NPC are pure Go.
set -e

if ! command -v go >/dev/null 2>&1; then
    echo "Error: Go is not installed or not on PATH." >&2
    exit 1
fi

cd "$(dirname "$0")"
mkdir -p bin

echo "Building server (pure Go)..."
(cd server && CGO_ENABLED=0 go build -trimpath -o ../bin/rektor87_server .)

echo "Building NPC bot (pure Go)..."
(cd npc && CGO_ENABLED=0 go build -trimpath -o ../bin/rektor87_npc .)

echo "Building client (raylib, needs CGO)..."
(cd client && CGO_ENABLED=1 go build -trimpath -o ../bin/rektor87_client .)

echo "Done. Binaries in ./bin/:"
ls -l bin
