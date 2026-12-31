package main

// Run with:  CGO_ENABLED=1 go test rektor87_client.go rektor87_client_test.go

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestGatherDirectory(t *testing.T) {
	serve := func(routes map[string]string) string {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, ok := routes[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, body)
		}))
		t.Cleanup(ts.Close)
		return strings.TrimPrefix(ts.URL, "http://")
	}

	// A world from the seed list that answers its own status check.
	seedWorld := serve(map[string]string{"/status.json": `{"title":"Seed World","online":3,"max_players":16,"placement_mode":"persistent"}`})
	// A live directory reporting two worlds (one of them malformed), plus a duplicate of the seed world.
	directory := serve(map[string]string{"/directory.json": `{"worlds":[
		{"title":"Busy World","world_url":"http://busy.example:7777/world.toml","online":9},
		{"title":"Quiet World","world_url":"quiet.example:7777","online":1},
		{"title":"Bad","world_url":"http://evil host@x:7777"},
		{"title":"Dup","world_url":"` + seedWorld + `","online":3}]}`})
	// The server we're connected to has no directory of its own.
	current := serve(map[string]string{})
	// The public list names one directory and one world.
	list := serve(map[string]string{"/list.json": `{"directories":["` + directory + `"],"worlds":[{"title":"Seed World","world_url":"` + seedWorld + `"}]}`})

	got := gatherDirectory(current, nil, "http://"+list+"/list.json", []string{"127.0.0.1:1|My Dead Server", "quiet.example:7777|Fav"})

	var rows []string
	for _, w := range got {
		rows = append(rows, directoryRowText(w))
	}
	want := []string{
		"* Quiet World  (quiet.example:7777)  -  1",
		"Busy World  (busy.example:7777)  -  9",
		"Dup  (" + seedWorld + ")  -  3",
		"* My Dead Server  (127.0.0.1:1)  -  offline",
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("directory rows:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}

	// With the list switched off and no directories, only bookmarks remain.
	got = gatherDirectory(current, nil, resolveWorldListURL("off"), []string{seedWorld})
	if len(got) != 1 || directoryRowText(got[0]) != "* Seed World  ("+seedWorld+")  -  3 / 16  -  open" {
		t.Errorf("bookmark-only directory = %+v", got)
	}

	if resolveWorldListURL("") != defaultWorldListURL || resolveWorldListURL("ftp://x") != "" || resolveWorldListURL("https://x/y.json") != "https://x/y.json" {
		t.Error("resolveWorldListURL mapping is wrong")
	}
}

func TestServerAddresses(t *testing.T) {
	cases := map[string]string{
		"play.example.org":                              "play.example.org:7777",
		"play.example.org:9000":                         "play.example.org:9000",
		"http://play.example.org:7777/world.toml":       "play.example.org:7777",
		"http://play.example.org:7777/arena/world.toml": "play.example.org:7777/arena",
		"play.example.org/Arena/":                       "play.example.org:7777/arena",
		"rektor87://10.0.0.5:7777/shop":                 "10.0.0.5:7777/shop",
		"play.example.org:7777/../../etc":               "play.example.org:7777",
		"play.example.org:7777/a/b":                     "play.example.org:7777",
		"":                                              "",
	}
	for in, want := range cases {
		if got := normalizeServerAddr(in); got != want {
			t.Errorf("normalizeServerAddr(%q) = %q, want %q", in, got, want)
		}
	}
	if h := serverHostOnly("play.example.org:7777/arena"); h != "play.example.org" {
		t.Errorf("serverHostOnly = %q", h)
	}
	if e, ok := cleanDirectoryEntry(DirectoryEntry{Title: "Arena", WorldURL: "http://play.example.org:7777/arena/world.toml"}); !ok || e.WorldURL != "play.example.org:7777/arena" {
		t.Errorf("directory entry for a sub-world rejected: %+v %v", e, ok)
	}
}

func TestLuaWorldAPI(t *testing.T) {
	script := `
	    log = {}
	    world.add_zone("door", 10, 0, 0, 2)
	    function on_zone_enter(name)
	        log[#log + 1] = "enter:" .. name
	        local id = world.find_prop("gate")
	        if id then
	            world.move_prop(id, 5, 9, 5)
	            world.turn_prop(id, 450)
	        end
	        world.play_sound("sounds/open.ogg", 0.5)
	        world.play_sound("../../etc/passwd")
	        world.play_sound("http://evil.example/x.ogg")
	        world.teleport(100, 2, 100)
	    end
	    function on_zone_exit(name)
	        log[#log + 1] = "exit:" .. name
	        world.show_prop(world.find_prop("gate"), false)
	    end
	    function on_tick(dt)
	        world.set_hud(table.concat(log, ",") .. "|" .. #world.props() .. "|" .. tostring(world.in_zone("door")))
	    end`
	env := newLuaWorldEnv(script, func(string) {})
	if env == nil {
		t.Fatal("script failed to load")
	}
	props := map[string]WorldProp{
		"p1": {PropID: "p1", Text: "The Gate", Pos: rl.Vector3{X: 1}},
		"p2": {PropID: "p2", Text: "lamp"},
	}
	at := func(x float32) { env.Tick(0.016, rl.Vector3{X: x}, rl.Vector3{}, 0, props) }

	at(0)
	if env.hudBanner != "|2|false" {
		t.Errorf("outside: hud = %q", env.hudBanner)
	}
	if _, ok := env.PropFX("p1"); ok {
		t.Error("prop changed before the zone was entered")
	}

	at(9) // inside the 2 m zone around x=10
	at(9)
	if env.hudBanner != "enter:door|2|true" {
		t.Errorf("inside: hud = %q (enter must fire exactly once)", env.hudBanner)
	}
	fx, ok := env.PropFX("p1")
	if !ok || !fx.HasPos || fx.Pos != (rl.Vector3{X: 5, Y: 9, Z: 5}) || !fx.HasYaw || fx.Yaw != 90 || fx.Hidden {
		t.Errorf("prop override = %+v", fx)
	}
	if tp, ok := env.TakeTeleport(); !ok || tp != (rl.Vector3{X: 100, Y: 2, Z: 100}) {
		t.Errorf("teleport = %+v %v", tp, ok)
	}
	if _, again := env.TakeTeleport(); again {
		t.Error("teleport delivered twice")
	}
	snds := env.TakeSounds()
	if len(snds) != 1 || snds[0].File != "sounds/open.ogg" || snds[0].Volume != 0.5 {
		t.Errorf("sounds = %+v (unsafe names must be dropped)", snds)
	}

	at(0)
	if fx, _ := env.PropFX("p1"); !fx.Hidden {
		t.Error("on_zone_exit did not hide the prop")
	}
	at(0)
	if env.hudBanner != "enter:door,exit:door|2|false" {
		t.Errorf("after leaving: hud = %q", env.hudBanner)
	}

	// Overrides are dropped when the prop itself is removed from the world.
	delete(props, "p1")
	at(0)
	if _, ok := env.PropFX("p1"); ok {
		t.Error("override kept for a removed prop")
	}

	for name, want := range map[string]bool{"a.wav": true, "sfx/door.ogg": true, "a.exe": false, "/abs.ogg": false, "..\\x.ogg": false, "a b.ogg": false} {
		if _, ok := cleanWorldSoundName(name); ok != want {
			t.Errorf("cleanWorldSoundName(%q) = %v, want %v", name, ok, want)
		}
	}
}
