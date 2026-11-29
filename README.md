# rektor87

`rektor87` is a standalone 3D multiplayer world platform built in Go with `raylib-go`, `gorilla/websocket`, `BurntSushi/toml`, and `gopher-lua`. It pairs a desktop 3D client and dedicated world server with an optional headless NPC client (`rektor87_npc`) that supports `llama.cpp` actions, prop trading, and spatial/chat interaction.

> **AI-Assisted Development Note:** This codebase and its documentation were developed with AI assistance ("vibe coded") alongside iterative local multi-client stress testing, sanity checks, and bug/regression passes.

## Components

* **`rektor87_client` (`rektor87_client_v45.go`)**: Desktop 3D client with walk/fly movement, first- and third-person cameras, glTF/`.glb` avatars and props (including animations), Ed25519 identity and signed asset transfers/licenses, spatial voice chat (PCM over WebSockets), sandboxed `world.lua` hooks, server directory browsing, and an optional late-night horror mode.
* **`rektor87_server` (`rektor87_server.go`)**: Dedicated WebSocket and HTTP world server serving `world.toml`, `.glb` world environments, `world.lua`, `/status.json`, and `/directory.json`, with Ed25519 challenge-response auth, placement modes (`forbid`, `ephemeral`, `admin_only`, `persistent`), prop caching/backups, bans/blocklists, and admin commands.
* **`rektor87_npc` (`rektor87_npc_v11.go`)**: Headless NPC bot supporting `stationary` and `wander` modes, owner follow/go/stay/wander commands, prop catalogs/trades, JSON-line stdin/stdout bridge events, and an OpenAI-compatible `llama.cpp` server endpoint.

## Quick Start

### 1. Run the Dedicated Server

```bash
go run ./rektor87_server.go -addr 0.0.0.0:7777 -dir ./rektor87_world -placement persistent
```

### 2. Run the 3D Client

```bash
go run ./rektor87_client_v45.go -server 127.0.0.1:7777 -nick Explorer
```

### 3. Run the Headless NPC (Optional)

```bash
go run ./rektor87_npc_v11.go -server 127.0.0.1:7777 -nick "[NPC] GuideBot" -mode wander
```

To generate a starter JSON config file:

```bash
go run ./rektor87_npc_v11.go -init-config ./npc.json
```

## Documentation

* [Controls & Chat Commands](CONTROLS_AND_COMMANDS.md)
* [Server Configuration & Admin Guide](SERVER_SETUP.md)
* [Headless NPC & llama.cpp Bridge](NPC_AND_LLAMA.md)
