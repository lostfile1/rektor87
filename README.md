# rektor87

A lightweight, self-contained 3D virtual world platform written in Go—featuring Ed25519 keypair identity, client-side `.glb` avatars and props, 35m spatial voice chat, portal warping across servers, Lua world scripting, and headless `llama.cpp`-driven NPC bots.

No Nginx reverse proxy, external asset CDN, or central account server is required: a single static `rektor87-server` binary serves `world.toml`, `environment.glb`, `world.lua`, `/status.json`, `/directory.json`, and the WebSocket relay on one port (`:7777` by default).

## Files

* `rektor87_client_v70.go` — Raylib 3D desktop client (Linux, FreeBSD, OpenBSD, macOS, Windows)
* `rektor87_server_v12.go` — Standalone single-port HTTP + WebSocket world server
* `rektor87_npc_v25.go` — Headless AI/patrol NPC bot with optional `llama.cpp` (`llama-server`) integration and prop trading
* `build.sh` — POSIX build and `go vet` verification script

## Quick Start

1. Make sure Go (1.22+) and a C compiler + Raylib system dependencies (`mesa`/`libGL`, `libX11`, `alsa-lib`/`sndio`) are installed.
2. Run the build script:
   ```sh
   chmod +x build.sh
   ./build.sh
   ```
3. Start a local dedicated server:
   ```sh
   ./rektor87-server -addr 127.0.0.1:7777 -placement persistent
   ```
4. Launch the 3D client:
   ```sh
   ./rektor87-client -server 127.0.0.1:7777 -nick whitepaperkat
   ```
5. *(Optional)* Start an NPC bot:
   ```sh
   ./rektor87-npc -config npc.json
   ```

## Controls & Commands

* **`WASD` + Mouse** — Move and look (`Shift` sprint, `Space` jump, `F` toggle walk/fly)
* **`[C]` / `[R]` / `[H]`** — Toggle 3rd-person camera (mouse wheel zooms) / Return to spawn / Toggle waypoints
* **`[I]`** — Open local `.glb` inventory (`[U]` upload, `[O]` open folder, `[R]` key-signed transfer, `[L]` creator resale lock)
* **`[G]` + `[P]`** — Toggle Build Mode and place props (`[Q/E]` yaw, `[Z/X]` pitch/roll, `[K]` flush-snap, `[B]` grid snap, `[X]`/`[Y]` undo/redo)
* **`[E]`** — Interact with props or offer a key-signed item transfer to a player
* **`[T]` or `/`** — Open chat (`/help`, `/connect`, `/near`, `/theme`, `/sky`, `/pin`, `/recap`, `/exportworld`)
* **`[V]` / `[M]` / `[U]`** — Hold Push-to-Talk (35m spatial voice) / Mute voice / Mute world radio
* **`[Tab]` / `[F1]` / `[F2]` / `[F5]`** — Server directory & bookmarks / Controls help / Client settings / Hot-reload `.glb` models

## License

MIT License — see `LICENSE`.
