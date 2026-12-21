#!/bin/sh
set -eu

# build.sh — build, vet and test rektor87.
#
#   ./build.sh            build everything (server, npc, client)
#   ./build.sh server     build only the server       (no C compiler needed)
#   ./build.sh npc        build only the NPC bot      (no C compiler needed)
#   ./build.sh client     build only the 3D client    (needs cgo + Raylib system libs)
#   ./build.sh test       vet + run the tests, build nothing
#
# The three programs are standalone `package main` files that live side by side,
# so every go command below names its file explicitly.

TARGET="${1:-all}"
case "$TARGET" in
    all|server|npc|client|test) ;;
    *) echo "usage: $0 [all|server|npc|client|test]" >&2; exit 2 ;;
esac

CLIENT_SRC="rektor87_client.go"
SERVER_SRC="rektor87_server.go"
NPC_SRC="rektor87_npc.go"

cd "$(dirname "$0")"

for f in "$CLIENT_SRC" "$SERVER_SRC" "$NPC_SRC"; do
    if [ ! -f "$f" ]; then
        echo "[ERR] Missing required file: $f (expected next to build.sh in $(pwd))" >&2
        exit 1
    fi
done

if ! command -v go >/dev/null 2>&1; then
    echo "[ERR] Go toolchain not found in PATH (need Go 1.23 or newer)." >&2
    exit 1
fi

want() { [ "$TARGET" = "all" ] || [ "$TARGET" = "$1" ]; }

echo "==> Fetching dependencies..."
if [ ! -f go.mod ]; then
    # Only reached when the .go files were copied without go.mod/go.sum.
    go mod init rektor87
    go get \
        github.com/BurntSushi/toml@v1.6.0 \
        github.com/gen2brain/raylib-go/raylib@v0.63.0 \
        github.com/gorilla/websocket@v1.5.3 \
        github.com/yuin/gopher-lua@v1.1.2
fi
go mod download

LDFLAGS="-s -w"

if want server || [ "$TARGET" = "test" ]; then
    echo "==> Server: vet + test"
    go vet "$SERVER_SRC"
    if [ -f rektor87_server_test.go ]; then
        go test -count=1 "$SERVER_SRC" rektor87_server_test.go
    fi
fi
if want server; then
    echo "==> Server: build"
    CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o rektor87-server "$SERVER_SRC"
fi

if want npc || [ "$TARGET" = "test" ]; then
    echo "==> NPC bot: vet"
    go vet "$NPC_SRC"
fi
if want npc; then
    echo "==> NPC bot: build"
    CGO_ENABLED=0 go build -trimpath -ldflags="$LDFLAGS" -o rektor87-npc "$NPC_SRC"
    if [ ! -f npc.json ]; then
        ./rektor87-npc -init-config npc.json
    fi
fi

if want client || [ "$TARGET" = "test" ]; then
    echo "==> Client: vet + test (cgo)"
    CGO_ENABLED=1 go vet "$CLIENT_SRC"
    if [ -f rektor87_client_test.go ]; then
        CGO_ENABLED=1 go test -count=1 "$CLIENT_SRC" rektor87_client_test.go
    fi
fi
if want client; then
    echo "==> Client: build"
    CGO_ENABLED=1 go build -trimpath -ldflags="$LDFLAGS" -o rektor87-client "$CLIENT_SRC"
fi

echo ""
echo "Done ($TARGET)."
if [ "$TARGET" != "test" ]; then
    echo ""
    echo "Quick local test:"
    echo "  1) ./rektor87-server -addr 127.0.0.1:7777 -placement persistent"
    echo "  2) ./rektor87-client -server 127.0.0.1:7777      (the first player to join becomes admin)"
    echo "  3) ./rektor87-npc -config npc.json"
fi
