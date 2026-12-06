#!/bin/sh
set -eu

# build.sh — Build & test harness for Rektor87 (Client v70, Server v12, NPC Bot v25)
# Note: Never pack files into a zip archive; download standalone .go files + this script directly.

CLIENT_SRC="rektor87_client.go"
SERVER_SRC="rektor87_server.go"
NPC_SRC="rektor87_npc.go"

for f in "$CLIENT_SRC" "$SERVER_SRC" "$NPC_SRC"; do
    if [ ! -f "$f" ]; then
        echo "[ERR] Missing required file: $f"
        echo "      Download $CLIENT_SRC, $SERVER_SRC, and $NPC_SRC into $(pwd) first."
        exit 1
    fi
done

if ! command -v go >/dev/null 2>&1; then
    echo "[ERR] Go toolchain not found in PATH."
    exit 1
fi

echo "==> [1/4] Initializing Go module & fetching dependencies..."
if [ ! -f go.mod ]; then
    go mod init rektor87
fi
go get \
    github.com/BurntSushi/toml@v1.6.0 \
    github.com/gen2brain/raylib-go/raylib@v0.63.0 \
    github.com/gorilla/websocket@v1.5.3 \
    github.com/yuin/gopher-lua@v1.1.2
go mod tidy

echo "==> [2/4] Running go vet sanity checks..."
go vet "$SERVER_SRC"
go vet "$NPC_SRC"
CGO_ENABLED=1 go vet "$CLIENT_SRC"

echo "==> [3/4] Compiling standalone binaries..."
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o rektor87-server "$SERVER_SRC"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o rektor87-npc "$NPC_SRC"
CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o rektor87-client "$CLIENT_SRC"

echo "==> [4/4] Generating default npc.json (if missing)..."
if [ ! -f npc.json ]; then
    ./rektor87-npc -init-config npc.json
fi

echo ""
echo "Build complete!"
echo "  Binaries : ./rektor87-server  ./rektor87-npc  ./rektor87-client"
echo ""
echo "Quick local test commands:"
echo "  1) Start server : ./rektor87-server -addr 127.0.0.1:7777 -placement persistent"
echo "  2) Start NPC    : ./rektor87-npc -config npc.json"
echo "  3) Start client : ./rektor87-client -server 127.0.0.1:7777"
