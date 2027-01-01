# rektor87

A small, self-hosted 3D virtual world written in Go. One server binary, one desktop client, one optional NPC bot — no accounts, no CDN, no reverse proxy.

- **Identity** is an Ed25519 keypair generated on first run; there is no central account server.
- **Avatars and props** are `.glb` files shared peer-to-peer through the server, addressed by SHA-256.
- **Worlds** are a folder: `world.toml`, `environment.glb`, `world.lua`. The server serves that folder and the WebSocket relay on one port (`:7777` by default).
- **Extras:** 35 m spatial voice chat, portals between servers, sandboxed Lua world scripts, and NPC bots that can be driven by a local `llama.cpp` server.

## What's in the repo

| File | What it is |
| --- | --- |
| `rektor87_server.go` | World server: HTTP + WebSocket on a single port. Pure Go. |
| `rektor87_client.go` | Raylib desktop client (Linux, FreeBSD, OpenBSD, macOS, Windows). Needs cgo. |
| `rektor87_npc.go` | Headless NPC bot (patrol / wander / fly / free-roam, optional `llama.cpp` chat). Pure Go. |
| `rektor87_*_test.go` | Tests for the server and the client's Lua sandbox. |
| `directory.json` | The public world list the client reads. |
| `build.sh` | Builds, vets and tests all three. |

Each program is a standalone `package main` file, so Go commands name the file explicitly (`go build rektor87_server.go`). `build.sh` does that for you.

## Download

Ready-made builds for Linux, Windows and macOS are attached to each [release](https://github.com/lostfile1/rektor87/releases) (created when a `v*` tag is pushed). To build from source instead, read on.

## Quick start

**You need:** Go 1.23+. The client also needs a C compiler and the Raylib system libraries. On Debian/Ubuntu:

```sh
sudo apt install build-essential libgl1-mesa-dev libegl1-mesa-dev libgbm-dev libdrm-dev \
  libx11-dev libxrandr-dev libxinerama-dev libxcursor-dev libxi-dev \
  libwayland-dev libxkbcommon-dev libasound2-dev
```

The server and NPC bot need none of that — `./build.sh server` works on a bare VPS.

```sh
./build.sh                                   # or: ./build.sh server | npc | client | test

./rektor87-server -addr 127.0.0.1:7777 -placement persistent
./rektor87-client -server 127.0.0.1:7777 -nick yourname
./rektor87-npc -config npc.json              # optional
```

The **first player to connect becomes admin** (saved to `world.toml`; bots are skipped). On a public server, pin the admin instead: `-admin <your 64-char public key>`.

## Controls

| Keys | Action |
| --- | --- |
| `WASD` + mouse | Move and look (`Shift` sprint, `Space` jump, `F` walk/fly) |
| `C` / `R` / `H` | Third-person camera (wheel zooms) / return to spawn / toggle waypoints and pins |
| `T` or `/` | Chat and commands |
| `E` | Interact with a prop, or offer a signed item transfer to a player |
| `I` | Inventory of local `.glb` files — `U` upload, `O` open folder, `R` signed transfer, `L` creator resale lock, `F` duplicate, `X` copy SHA-256 |
| `G` then `P` | Build mode, place prop — `Q/E` yaw, `Z/X` pitch/roll, `N` align to surface, `K` snap to prop, `B` grid snap, `+/-` scale, `0` level |
| `X` / `Y` | Undo / redo prop placement |
| `V` / `M` / `U` | Push-to-talk / mute voice / mute world radio |
| `Tab` | Public world list, bookmarks and direct connect |
| `F1` `F2` `F3` `F5` `F12` | Help / settings / online players / hot-reload models / screenshot |

## Chat commands

- **Getting around:** `/connect <host:port>`, `/fav [add|del]`, `/pin <name>`, `/pins`, `/tppin <name>`, `/renamepin <old> <new>`, `/delpin <name>`, `/portals`
- **Building:** `/exportradius [m]`, `/exportworld`, `/importworld <file.toml>`, `/stamp <file.toml>`, `/copyprop`, `/pasteprop`, `/stack`, `/align`, `/labelprop <text>`, `/inspect`, `/clearmyprops`, `/giveprop <prop> <player>`
- **Prop labels with behaviour:** `[SPIN]` or `[BOB]` for idle motion; a `BEACON:` or `SIGNAL:` prefix adds pulse rings and a proximity ping.
- **Social:** `/nick`, `/tag <status|clear>`, `/outfit [save <slot>|<slot>]`, `/theme`, `/sky`, `/me <action>`, `/wave`, `/nod`, `/dance`, `/sit`, `/w <player> <msg>`, `/say <msg>`, `/near`, `/whois`, `/ignore`, `/quiet`, `/recap`, `/horror`, `/glitch`

## Running a server

```
-addr         listen address (default 0.0.0.0:7777)
-dir          world folder (default ./rektor87_world, created on first run)
-worlds       folder of extra worlds, one per subfolder (see Hosting several worlds)
-domain       public hostname/IP players connect to; set it on public servers (see Security notes)
-placement    forbid | ephemeral | admin_only | verified_only | persistent
-admin        comma-separated admin public keys
-pow-bits     login proof-of-work difficulty, 0–24 (default 12)
-trust-proxy  trust X-Real-IP / X-Forwarded-For (only behind your own proxy)
-announce     directory server(s) to list this world in, comma-separated (see Public world list)
-log          log file path, or "none"
```

**Placement modes**

| Mode | Who can place props | Kept after restart |
| --- | --- | --- |
| `forbid` | nobody | — |
| `ephemeral` | anyone; props vanish when their owner leaves | no |
| `admin_only` | admins | yes |
| `verified_only` | admins and keys listed in `builders.txt` | yes |
| `persistent` | anyone | yes |

**Admin commands** (in chat, admins only): `/setspawn`, `/setenv <file.glb>`, `/setmotd`, `/setplacement`, `/maxplayers`, `/powbits`, `/addportal`, `/delportal`, `/clearportals`, `/setradio <url> [title]`, `/clearradio`, `/kick`, `/ban`, `/unban`, `/bans`, `/blockhash`, `/unblockhash`, `/blockedhashes`, `/addadmin`, `/deladmin`, `/admins`, `/addbuilder`, `/delbuilder`, `/builders`, `/banfeed`, `/federatedbans`, `/backupprops`, `/backups`, `/restoreprops <file>`, `/clearprops`, `/horrormode`, `/whois <player>`, `/reload`. Type `help` in the server console for the console equivalents.

**The world folder**

| File | Purpose | Served over HTTP |
| --- | --- | --- |
| `world.toml`, `environment.glb`, `world.lua` | The world itself | yes |
| other `.glb`, images, audio | Extra assets you add | yes |
| `world_props.json`, `backups/` | Saved props and rollback snapshots | no |
| `bans.txt`, `banned_ips.txt`, `banned_hwids.txt`, `blocked_items.txt`, `builders.txt`, `moderators.txt` | Moderation lists (edited live, reloaded automatically) | no |
| `rektor87.log`, `audit.log`, `prop_cache/` | Logs and cached uploads | no |

Only world assets (`.toml`, `.glb`, `.gltf`, `.bin`, `.lua`, common image and audio types) are served; everything else in the folder stays private. `/status.json` and `/directory.json` are always available.

Other server features: federated ban feeds, automatic prop backups, an idle timeout, rotating announcements, and an optional midnight "horror mode" window (00:00–03:00) — all set under `[rules]` in `world.toml`.

## Hosting several worlds on one server

One server process can host many worlds on the same port. Put each extra world in its own subfolder and point `-worlds` at the parent folder:

```sh
mkdir -p worlds/arena worlds/shop
./rektor87-server -dir ./rektor87_world -worlds ./worlds -domain play.example.org
```

| World | Folder | Address players use |
| --- | --- | --- |
| main | `./rektor87_world` | `play.example.org:7777` |
| arena | `./worlds/arena` | `play.example.org:7777/arena` |
| shop | `./worlds/shop` | `play.example.org:7777/shop` |

- Each world is fully separate: its own `world.toml`, environment, script, props, bans, players and chat. A new empty subfolder is filled with starter files on the next start.
- Folder names become the address, so use only `a-z`, `0-9`, `-` and `_`.
- Admins of the main world are **server admins**: they are admins in every world and are the only ones who can create or remove worlds. Only the main world gives admin to its first visitor.
- All worlds show up in the `Tab` world list automatically, and each one announces itself when `-announce` is set.
- Link worlds with portals: stand where the portal should be and type `/addportal arena` (or `/addportal main`).
- `-placement` is only the starting building mode for new worlds; after that each sub-world follows its own `world.toml`, so one can be open while another is admins-only.
- In the server console, `worlds` lists every hosted world and `world <name>` (or `world main`) switches which one the console commands apply to.
- Opening `http://host:7777/` in a browser shows the world's status page with links to the other worlds.

### Creating worlds while the server runs

Server admins can manage worlds from chat, in any world, with no restart (the server must have been started with `-worlds`):

| Command | What it does |
| --- | --- |
| `/worlds` | Lists every world on the server and its address. Anyone can use it. |
| `/newworld <name> [owner]` | Creates the world and brings it online at `host:port/<name>`. With an owner (a nick in your world, or a public key), that player becomes its admin. |
| `/giveworld <world> <player>` | Makes a player admin of one world, and only that world. |
| `/takeworld <world> <player>` | Removes that admin again. |
| `/delworld <name>` | Takes a world offline. Its folder is kept, renamed to `.removed-<name>-<time>`; rename it back and restart to restore it. |

With an optional `from <world>` at the end, `/newworld` copies an existing world — its settings, environment, script, sounds and props — as the starting point: `/newworld arena2 from arena`. Staff lists, bans, logs and backups are not copied.

A world owner has the normal admin commands inside their world (`/setenv`, `/setmotd`, `/kick`, `/addadmin`, `/deladmin`, …) but can't create, remove or hand out worlds. Owners are stored in that world's own `world.toml` under `[rules] admins`.

The server console has `newworld <name>` and `delworld <name>` too.

### Letting players claim their own world

Off by default. Turn it on in the **main** world's `world.toml`:

```toml
[hosting]
player_worlds = true          # any player may /claimworld
worlds_per_player = 1
templates = ["lobby"]         # worlds players may copy when claiming
claimed_max_props = 128       # limits written into each claimed world
claimed_max_cache_mb = 64
```

Players then type `/claimworld <name>` or `/claimworld <name> from lobby`. They become owner and admin of that world only, and can remove it again with `/delworld <name>` (which frees their slot). Claims are limited per player and per connection address, the server never hosts more than 64 worlds, and only the 16 most recently removed player worlds are kept on disk.

## Moderation

Every world has three levels of staff:

| Role | How you get it | Can do |
| --- | --- | --- |
| Admin | `world.toml`, `-admin`, `/addadmin`, or owning the world | everything in that world |
| Moderator | `/addmod <player>` by an admin (stored in `moderators.txt`) | `/kick`, `/mute <player> [minutes]`, `/unmute`, `/reports` |
| Player | — | `/report <player> <what happened>` |

- A muted player can't chat or use voice until the mute ends (10 minutes unless a time is given); leaving and rejoining doesn't lift it. They can still send a report.
- Reports go to the admins and moderators who are online, are shown by `/reports`, and are written to `audit.log`.
- Moderators can't act on admins or on each other. `/delmod` and `/mods` are for admins.

## World limits

Each world has its own caps, set under `[rules]` in its `world.toml`:

```toml
[rules]
max_props = 512              # props in the whole world
max_props_per_player = 32    # props one player may own
max_cache_mb = 512           # disk space for uploaded prop files
```

World owners can't change these from inside the game; only whoever can edit the file can. Worlds that players claim start with the `claimed_*` values from `[hosting]`.

## World scripting

Each world can ship a `world.lua`. Every player's client downloads and runs it in a sandbox (no file or network access, a time limit per call), so what a script does is seen by the player it happens to — a door that opens when you walk up opens for you.

**Callbacks you can define**

| Function | Called when |
| --- | --- |
| `on_tick(dt)` | every frame |
| `on_zone_enter(name)` / `on_zone_exit(name)` | you walk into or out of a zone |
| `on_interact(prop_id, who)` | a player presses `E` on a prop |
| `on_chat(sender, text)` | a chat line arrives |

**The `world` API**

| Call | What it does |
| --- | --- |
| `world.player_pos()`, `world.spawn_pos()` | `x, y, z` |
| `world.peer_count()`, `world.time()`, `world.dist(x1,y1,z1, x2,y2,z2)` | info and helpers |
| `world.set_hud(text)`, `world.notify(text)` | banner text, chat notice |
| `world.add_zone(name, x, y, z, radius)`, `world.remove_zone(name)`, `world.in_zone(name)` | trigger zones (up to 64) |
| `world.props()`, `world.find_prop(label)`, `world.prop_label(id)`, `world.prop_pos(id)`, `world.nearest_prop()`, `world.prop_count()` | look props up; `find_prop` matches part of a label |
| `world.move_prop(id, x, y, z)`, `world.turn_prop(id, degrees)`, `world.show_prop(id, visible)`, `world.reset_prop(id)` | move, turn or hide a prop for this player (the saved world is untouched) |
| `world.teleport(x, y, z)` | move the player (lifts, doors) |
| `world.play_sound(file [, volume])` | play a `.wav`, `.ogg`, `.mp3` or `.flac` from the world folder (max 2 MB each) |

A sliding door that opens as you approach:

```lua
local door = nil
world.add_zone("doorway", 0, 2, -6, 3)

function on_zone_enter(name)
    door = door or world.find_prop("door")       -- a prop labelled "door"
    if name == "doorway" and door then
        local x, y, z = world.prop_pos(door)
        world.move_prop(door, x + 2, y, z)
        world.play_sound("sounds/door.ogg")
    end
end

function on_zone_exit(name)
    if name == "doorway" and door then world.reset_prop(door) end
end
```

## Public world list

Press `Tab` in the client to see worlds you can join. The list is built from three places:

1. **`directory.json` in this repo** — fetched from GitHub when the screen opens. It names worlds that are always shown and directory servers to ask for more.
2. **Directory servers** — every rektor87 server is also a directory at `/directory.json`. It lists itself plus any world that announces to it.
3. **Your bookmarks** (`/fav`), marked with `*`.

**List your world.** Either:

- announce to a directory server — it then shows up live, with player counts, for as long as it is running:
  ```sh
  ./rektor87-server -domain play.example.org -announce http://directory.example.org:7777
  ```
  `-announce` takes several comma-separated directories. The directory only accepts a world whose address points back at the machine announcing it, so `-domain` must be the public name or IP players use.
- or open a pull request adding it to `directory.json`:
  ```json
  {
    "directories": ["directory.example.org:7777"],
    "worlds": [{ "title": "My World", "world_url": "play.example.org:7777" }]
  }
  ```

**Run a directory.** Start any server on a public address; other worlds point `-announce` at it. Add it under `"directories"` in `directory.json` so every client asks it.

**Client settings** (`settings.toml`): `directories = ["host:port"]` adds your own directory servers; `world_list_url = "off"` stops the client from fetching the list from GitHub, or set it to your own URL.

## NPC bots

`./rektor87-npc -init-config npc.json` writes a starter config. Modes are `stationary`, `wander`, `fly` and `player` (free roam); bots can patrol waypoints, greet nearby players, hand out props from a `props/` folder (`give <name>`), and answer chat through a local `llama-server` (`-llama http://127.0.0.1:8080`). Set `owner_pubkey` in the config to control a bot in-world by chatting `come`, `follow`, `stay`, `wander`, `fly` near it.

## Security notes

- `world.lua` is downloaded from whichever server you join and runs in a sandbox: no file, OS or package access, and a time limit per call.
- The server rebuilds every relayed message from a fixed set of fields, strips control characters from chat, and rate-limits chat, state, voice and asset traffic.
- Logins are signed challenges bound to the host name the player dialled, so one server can't replay a visitor's login against another. This only protects your server if it knows its own name: **on a public server always pass `-domain <hostname or IP players connect to>`**. Without it the server accepts any name (fine for LAN and local testing).

## Development

Every push and pull request runs the tests on GitHub Actions (`.github/workflows/ci.yml`). Pushing a tag such as `v1.0.0` builds the downloads and publishes a release (`release.yml`).

```sh
./build.sh test                                                   # vet + tests for everything
go test -race rektor87_server.go rektor87_server_test.go          # server only
CGO_ENABLED=1 go test rektor87_client.go rektor87_client_test.go  # Lua sandbox
```

## License

MIT — see [LICENSE.md](LICENSE.md).
