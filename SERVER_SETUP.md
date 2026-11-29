# Server Configuration & Admin Guide

## Server CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-addr` | `0.0.0.0:7777` | Listen address (`host:port`) |
| `-domain` | Auto-detected from `-addr` | Domain or IP bound to Ed25519 auth challenges |
| `-dir` | `./rektor87_world` | World directory for config, assets, caches, and logs |
| `-http` | `true` | Serve `world.toml`, `.glb`/`.lua` assets, `/status.json`, and `/directory.json` |
| `-placement` | `ephemeral` | `forbid`, `ephemeral`, `admin_only`, or `persistent` |
| `-trust-proxy` | `false` | Trust `X-Real-IP` and `X-Forwarded-For` headers |
| `-announce` | `""` | Optional directory `http(s)` URL to POST status pings every 60s |
| `-admin` | `""` | Comma-separated 64-char hex Ed25519 admin public keys |
| `-log` | `<dir>/rektor87.log` | Log file path (`none` to disable file logging) |
| `-verbose` | `false` | Enable verbose logging flag |

## Placement Modes

* **`forbid`**: Rejects `PROP_SPAWN` attempts from clients.
* **`ephemeral`**: Allows prop placement during a session and removes a player's props when they disconnect.
* **`admin_only`**: Restricts prop placement to configured admins and persists props to `world_props.json`.
* **`persistent`**: Allows prop placement and saves props to `world_props.json` (with `.glb` caching under `prop_cache/`).

## Admin & Console Commands

Admins in-game can use `/setspawn`, `/setenv`, `/horrormode`, `/addportal`, `/delportal`, `/clearportals`, `/setradio`, `/clearradio`, `/banfeed`, `/federatedbans`, `/blockhash`, `/unblockhash`, `/backupprops`, `/restoreprops`, `/maxplayers`, `/whois`, `/addadmin`, `/unban`, `/kick`, `/ban`, and `/clearprops`.

Interactive server console commands include `help`, `status`, `debug`, `verbose`, `reload`, `say <msg>`, `backupprops`, `clearprops`, `kick <nick|pubkey>`, `ban <nick|pubkey>`, `unban <pubkey|ip|hwid>`, `blockhash <sha256>`, and `unblockhash <sha256>`.
