# rektor87

A lightweight, self-contained 3D virtual world platform written in Go—featuring Ed25519 keypair identity, client-side `.glb` avatars and props, 35m spatial voice chat, portal warping across servers, Lua world scripting, and headless `llama.cpp`-driven NPC bots.

No Nginx reverse proxy, external asset CDN, or central account server is required: a single static `rektor87-server` binary serves `world.toml`, `environment.glb`, `world.lua`, `/status.json`, `/directory.json`, and the WebSocket relay on one port (`:7777` by default).

## Files

* `rektor87_client.go` — Raylib 3D desktop client (Linux, FreeBSD, OpenBSD, macOS, Windows)
* `rektor87_server.go` — Standalone single-port HTTP + WebSocket world server
* `rektor87_npc.go` — Headless AI/patrol NPC bot with optional `llama.cpp` (`llama-server`) integration and prop trading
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

## Controls & Keybinds

* **`WASD` + Mouse** — Move and look (`Shift` sprint, `Space` jump, `F` toggle walk/fly)
* **`[C]` / `[R]` / `[H]`** — Toggle 3rd-person camera (mouse wheel zooms) / Return to spawn / Toggle waypoints & pins
* **`[I]`** — Open local `.glb` inventory (`[U]` upload, `[O]` open folder, `[R]` key-signed transfer, `[L]` creator resale lock, `[F]` duplicate, `[X]` copy SHA-256)
* **`[G]` + `[P]`** — Toggle Build Mode and place props (`[Q/E]` yaw, `[Z/X]` pitch/roll, `[N]` align to surface normal, `[K]` flush-snap to prop, `[B]` grid snap, `[+/-]` scale, `[0]` level tilt)
* **`[X]` / `[Y]`** — Undo / Redo prop placement or movement
* **`[E]`** — Interact with props or offer a key-signed item transfer to a player
* **`[T]` or `/`** — Open chat & commands
* **`[V]` / `[M]` / `[U]`** — Hold Push-to-Talk (35m spatial voice) / Mute voice / Mute world radio
* **`[Tab]` / `[F1]` / `[F2]` / `[F3]` / `[F5]` / `[F12]`** — Server directory & bookmarks / Controls help / Client settings / Online peers / Hot-reload `.glb` models / Screenshot

## Chat & Builder Commands

* **Navigation & Pins:** `/connect <host:port>`, `/fav [add|del]`, `/pin <name>`, `/pins`, `/tppin <name>`, `/renamepin <old> <new>`, `/delpin <name>`
* **Building & Blueprints:** `/exportradius [m]`, `/exportworld`, `/importworld <file.toml>`, `/stamp <file.toml>`, `/copyprop`, `/pasteprop`, `/stack`, `/align`, `/labelprop <text>`, `/inspect`, `/clearmyprops`
* **Prop Tags & Beacons:** Label props with `[SPIN]` or `[BOB]` for client-side idle motion, or prefix labels with `BEACON:` / `SIGNAL:` for expanding pulse rings and proximity audio pings.
* **Social & Customization:** `/nick <name>`, `/tag <status|clear>`, `/outfit [save <slot>|<slot>]`, `/theme`, `/sky`, `/me <action>`, `/wave`, `/nod`, `/dance`, `/sit`, `/w <peer> <msg>`, `/say <msg>`, `/near`, `/whois`, `/ignore`, `/quiet`, `/recap`, `/horror`, `/glitch`

## Server & NPC Features

* **Standalone Server (`rektor87-server`):** Single-port HTTP + WebSocket relay with multi-host Ed25519 challenge verification for seamless cross-port portal warping, persistent prop backups & rollback diffs (`/backupprops`, `/backups`, `/restoreprops`), rotating `audit.log`, federated ban feeds, and `/horrormode` midnight schedules (`00:00–03:00`).
* **NPC Bots (`rektor87-npc`):** Supports `stationary`, `wander`, `fly`, and `player` free-roam modes, waypoint patrols, `lore_lines` rumor pools, proximity greetings/linger/departure reactions, prop trading (`give <name>`), and `llama.cpp` (`/v1/chat/completions`) action generation.

## License

MIT License — see `LICENSE`.
