# Headless NPC & `llama.cpp` Bridge

`rektor87_npc` connects to a `rektor87` server as an automated or LLM-driven character without requiring a graphical window.

## Configuration & Flags

Supports loading JSON from `-config <path>` (or `./npc.json` if present), generating a starter config with `-init-config <path>`, and overriding values via CLI flags (`-server`, `-nick`, `-profile`, `-mode`, `-avatar`, `-scale`, `-x`, `-y`, `-z`, `-yaw`, `-radius`, `-speed`, `-llama`, `-llama-model`, `-persona`, `-allow-npc-chat`, `-greeting`, `-props-dir`).

Players can request props in chat via `props` / `list props` and `give <name>` / `request <name>` / `prop <name>`, and owners matching `owner_pubkey` can issue `come`/`here`, `follow`, `stay`/`stop`, `wander`/`roam`, and `go <x> <z>` (or `go <x> <y> <z>`).
