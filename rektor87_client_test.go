package main

// Run with:  CGO_ENABLED=1 go test rektor87_client.go rektor87_client_test.go

import (
	"testing"
	"time"

	rl "github.com/gen2brain/raylib-go/raylib"
)

func TestLuaSandbox(t *testing.T) {
	var notes []string
	notify := func(s string) { notes = append(notes, s) }
	tick := func(e *LuaWorldEnv) { e.Tick(0.016, rl.Vector3{X: 1, Y: 2, Z: 3}, rl.Vector3{}, 0, nil) }

	// The starter script shipped by the server keeps working.
	ok := newLuaWorldEnv(`function on_tick(dt)
	    local x, y, z = world.player_pos()
	    world.set_hud(string.format("POS: %.1f, %.1f, %.1f", x, y, z))
	end`, notify)
	if ok == nil {
		t.Fatal("starter script failed to load")
	}
	tick(ok)
	if ok.hudBanner != "POS: 1.0, 2.0, 3.0" {
		t.Errorf("hud = %q", ok.hudBanner)
	}

	// Nothing that reaches the filesystem or loads code is exposed.
	probe := newLuaWorldEnv(`function on_tick(dt)
	    local leaked = {}
	    for _, name in ipairs({"io", "os", "package", "require", "dofile", "loadfile", "load", "loadstring", "debug", "module"}) do
	        if _G[name] ~= nil then leaked[#leaked + 1] = name end
	    end
	    world.set_hud(table.concat(leaked, ","))
	end`, notify)
	if probe == nil {
		t.Fatal("probe script failed to load")
	}
	tick(probe)
	if probe.hudBanner != "" {
		t.Errorf("sandbox exposes: %s", probe.hudBanner)
	}

	// An endless loop at load time is cut off instead of hanging the client.
	start := time.Now()
	if env := newLuaWorldEnv(`while true do end`, notify); env != nil {
		t.Error("endless top-level script was accepted")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("load took %v", d)
	}

	// An endless loop inside a hook disables the script and tells the player.
	loop := newLuaWorldEnv(`function on_tick(dt) while true do end end`, notify)
	if loop == nil {
		t.Fatal("hook script failed to load")
	}
	start = time.Now()
	tick(loop)
	if loop.L != nil {
		t.Error("runaway script was not shut down")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("runaway hook took %v", d)
	}
	if len(notes) == 0 {
		t.Error("player was not told the script stopped")
	}
	tick(loop) // must be a no-op, not a crash

	// Memory bombs through string.rep are refused.
	bomb := newLuaWorldEnv(`function on_tick(dt) local s = string.rep("x", 2000000000) end`, notify)
	tick(bomb)
	if bomb.L != nil {
		t.Error("string.rep bomb was not stopped")
	}
	small := newLuaWorldEnv(`function on_tick(dt) world.set_hud(string.rep("ab", 3)) end`, notify)
	tick(small)
	if small.hudBanner != "ababab" {
		t.Errorf("string.rep broke: %q", small.hudBanner)
	}
}
