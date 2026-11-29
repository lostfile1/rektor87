# Controls & Chat Commands

## Client CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-server` | `127.0.0.1:7777` | Dedicated server `host:port` |
| `-nick` | Saved / pubkey prefix | Player display name (up to 24 chars) |
| `-avatar` | Starter avatar | Path to a local `.glb` avatar file |
| `-prop` | `crate.glb` | Path to a local `.glb` prop file |
| `-profile` | `""` | Suffix for `~/.rektor87-client-<profile>` |
| `-nomic` | `false` | Disable microphone capture |

## Movement & Camera

* **`WASD`**: Move horizontally (or fly along look/strafe vectors in Fly mode)
* **Mouse**: Look around when cursor is locked (click window to lock, `Esc` to unlock)
* **`Left Shift`**: Sprint / speed boost
* **`Space`**: Jump (Walk mode) or ascend (Fly mode)
* **`Left Ctrl`**: Descend (Fly mode)
* **`F`**: Toggle Walk / Fly mode
* **`C`**: Toggle first-person / third-person camera (when not cloning a prop you own)
* **Mouse Wheel**: Zoom third-person camera distance (`1.5m` to `9.0m`)
* **`R`**: Respawn at world spawn (when not in Build Mode)
* **`H`**: Toggle spawn waypoint indicator

## Build Mode & Prop Editing

* **`G`**: Toggle Build Mode ghost preview (`Esc` exits Build Mode)
* **`P`**: Place prop or commit a prop move
* **`B`**: Toggle snap-to-grid (`1.0m` XZ, `0.5m` Y, `45°` yaw)
* **`N`**: Cycle next prop in inventory
* **`Q` / `E`**: Rotate prop yaw left / right
* **`Z` / `X`**: Adjust prop pitch / roll tilt
* **`PageUp` / `PageDown`**: Adjust prop height offset
* **`-` / `=`**: Adjust prop scale
* **`R`** (in Build Mode): Reset prop yaw, pitch, roll, height offset, scale, and animation clip
* **`F4`** (in Build Mode): Request `/setspawn` at current position
* **`X`** (outside Build Mode): Undo last placed prop owned by you

## Inventory, Comms & Overlays

* **`I`**: Open/close Inventory (`[1]` Props, `[2]` Avatars, `Up/Down` or `W/S` select, `Enter` equip/arm, `U` file picker, `O` open folder, `F` duplicate `.glb`, `X` copy SHA-256 hash, `L` toggle creator transfer/resale lock, `R` send signed offer to online peer, `D` delete)
* **Drag & Drop `.glb`**: Import an avatar or prop `.glb` directly into the client
* **`T` or `/`**: Open chat / command bar (`Up/Down` history, `Ctrl+C` / `Ctrl+V` clipboard, `Enter` send, `Esc` cancel)
* **`V`** (hold): Push-to-talk spatial voice (`35m` radius; uses `aucat` on FreeBSD/OpenBSD and `arecord` on Linux)
* **`M`** (when not moving your own prop): Mute/unmute incoming voice
* **`U`**: Mute/unmute ambient world radio (`mpv` or `ffplay`)
* **`Tab`**: Open Server Directory & Direct Connect modal
* **`F1`**: Toggle Help overlay
* **`F2`**: Toggle Client Settings overlay
* **`F3`**: Toggle Online Peers overlay (teleport to peer with `Enter`, block/unblock with `B`)
* **`F5`**: Rescan and hot-reload avatar and prop `.glb` models from disk
* **`F12`**: Save screenshot to `exports/rektor87_<timestamp>.png`
* **`1`–`9` / `0`**: Pin avatar glTF animation clip `1`–`9`, or `0` for automatic Idle/Walk/Run selection

## Client Chat & Slash Commands

* `/help`, `/horror`, `/unglitch`, `/blockhash <sha256>`, `/unblockhash <sha256>`, `/pubkey`, `/copykey`, `/uploadavatar [path]`, `/openavatars`, `/clear`, `/chatlog`, `/range`, `/portals`, `/clearmyprops`, `/labelprop <text>`, `/exportworld`, `/nick <name>`, `/say <msg>`, `/w <peer> <msg>`, `/me <action>`, `/outfit <list|save <slot>|<slot>>`, `/connect <addr>`, `/fav [add|del] [addr]`, `/anim [auto|next|1..N]`, `/mint <buyer> <free|locked>`, `/setspawn [x y z]`
