package main

// Run with:  go test rektor87_server.go rektor87_server_test.go
// (the repo keeps three standalone `package main` programs side by side, so tests
// are run against the server file explicitly; build.sh does this for you).

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/gorilla/websocket"
)

func TestSetTOMLKey(t *testing.T) {
	base := strings.Split(`[world]
title = "T"
motd = "old"
motd_color = "red"

[rules]
placement_mode = "persistent"
admins = [
  "aa",
  "bb",
]

[[portals]]
name = "p"
url = "host:1"
pos = [1.0, 2.0, 3.0]`, "\n")

	decode := func(lines []string) WorldConfigTOML {
		t.Helper()
		var wc WorldConfigTOML
		if _, err := toml.Decode(strings.Join(lines, "\n"), &wc); err != nil {
			t.Fatalf("result is not valid TOML: %v\n%s", err, strings.Join(lines, "\n"))
		}
		return wc
	}
	clone := func() []string { return append([]string(nil), base...) }

	// Replacing a key must not clobber a longer key sharing its prefix.
	out := setTOMLKey(clone(), "world", "motd", `motd = "new"`)
	if wc := decode(out); wc.World.MOTD != "new" {
		t.Errorf("motd = %q, want new", wc.World.MOTD)
	}
	if !strings.Contains(strings.Join(out, "\n"), `motd_color = "red"`) {
		t.Errorf("motd_color was overwritten")
	}

	// A missing key in [rules] must land in [rules], not inside the trailing [[portals]].
	out = setTOMLKey(clone(), "rules", "max_players", "max_players = 8")
	wc := decode(out)
	if wc.Rules.MaxPlayers != 8 {
		t.Errorf("max_players = %d, want 8 (key was written into the wrong table)", wc.Rules.MaxPlayers)
	}
	if len(wc.Portals) != 1 || wc.Portals[0].Name != "p" {
		t.Errorf("portals damaged: %+v", wc.Portals)
	}

	// A multi-line array value is replaced as a whole.
	out = setTOMLKey(clone(), "rules", "admins", `admins = ["cc"]`)
	wc = decode(out)
	if len(wc.Rules.Admins) != 1 || wc.Rules.Admins[0] != "cc" {
		t.Errorf("admins = %v, want [cc]", wc.Rules.Admins)
	}

	// A missing section is appended.
	out = setTOMLKey(clone(), "assets", "environment", `environment = "e.glb"`)
	decode(out)
	if !strings.Contains(strings.Join(out, "\n"), "[assets]\nenvironment = \"e.glb\"") {
		t.Errorf("section not appended:\n%s", strings.Join(out, "\n"))
	}
}

func TestIsPublicWorldPath(t *testing.T) {
	cases := map[string]bool{
		"/world.toml":                 true,
		"/environment.glb":            true,
		"/world.lua":                  true,
		"/textures/sky.png":           true,
		"/rektor87.log":               false,
		"/rektor87.log.1":             false,
		"/audit.log":                  false,
		"/bans.txt":                   false,
		"/banned_ips.txt":             false,
		"/world_props.json":           false,
		"/world_props.json.corrupt":   false,
		"/world.toml.tmp":             false,
		"/backups/world_props_1.json": false,
		"/backups":                    false,
		"/prop_cache/abc.glb":         false,
		"/prop_cache/abc.glb.owner":   false,
		"/.first_admin_claimed":       false,
		"/.git/config.toml":           false,
		"/noext":                      false,
		"/Backups/world_props_1.json": false,
		"/PROP_CACHE/abc.glb":         false,
	}
	for p, want := range cases {
		if got := isPublicWorldPath(p); got != want {
			t.Errorf("isPublicWorldPath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestSmallValidators(t *testing.T) {
	if !isValidPropID("a1b2c3") || !isValidPropID("baked_door-1") {
		t.Error("valid prop IDs rejected")
	}
	for _, bad := range []string{"", "a b", "x\ny", "../x", strings.Repeat("a", 65)} {
		if isValidPropID(bad) {
			t.Errorf("isValidPropID(%q) = true", bad)
		}
	}
	h := strings.Repeat("AB", 32)
	if got := normalizeAvatarHash(h); got != strings.ToLower(h) {
		t.Errorf("normalizeAvatarHash did not lowercase: %q", got)
	}
	if got := normalizeAvatarHash("not-a-hash"); got != "none" {
		t.Errorf("normalizeAvatarHash(junk) = %q, want none", got)
	}
	if !checkPoWTarget("n", "p", 0, 0) {
		t.Error("0 PoW bits must always pass")
	}
	for _, m := range []string{"forbid", "ephemeral", "admin_only", "verified_only", "persistent"} {
		if !isValidPlacementMode(m) {
			t.Errorf("placement mode %q rejected", m)
		}
	}
	if isValidPlacementMode("anything") {
		t.Error("bogus placement mode accepted")
	}
}

// ---- end-to-end harness -------------------------------------------------------

func newTestServer(t *testing.T, placement string) (*Rektor87Server, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	if err := ensureWorldDir(dir, "127.0.0.1:0", "127.0.0.1", placement); err != nil {
		t.Fatal(err)
	}
	srv := &Rektor87Server{
		domain: "127.0.0.1", worldDir: dir, serveHTTP: true,
		ipHandshakeAt: make(map[string][]time.Time),
		placementMode: placement, placementExplicit: true,
		startedAt: time.Now(), worldTitle: "test", worldSpawn: []float32{0, 2, 10},
		adminKeys: make(map[string]bool), cliAdmins: map[string]bool{strings.Repeat("f", 64): true},
		bannedKeys: make(map[string]bool), fedBannedKeys: make(map[string]bool),
		bannedIPs: make(map[string]bool), bannedHWIDs: make(map[string]bool),
		blockedItems: make(map[string]bool), clients: make(map[string]*ClientConn),
		props: make(map[string]WireMsg), propAssemblies: make(map[string]*AssetAssembler),
		ipConns: make(map[string]int), announcedWorlds: make(map[string]StatusResponse),
		tomlAdmins: make(map[string]bool), inheritedAdmins: make(map[string]bool),
		modKeys: make(map[string]bool), mutedUntil: make(map[string]time.Time),
	}
	srv.reloadConfigFiles(true)
	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleRoot)
	ts := httptest.NewServer(mux)
	t.Cleanup(func() { srv.shutdown(); ts.Close() })
	return srv, ts
}

type testPeer struct {
	t    *testing.T
	conn *websocket.Conn
	pub  string
}

// dialPeer performs the CHALLENGE/AUTH handshake. upper sends the key in upper case.
func dialPeer(t *testing.T, ts *httptest.Server, nick string, upper bool) *testPeer {
	t.Helper()
	return dialPeerAt(t, ts.URL, nick, upper)
}

// dialPeerAt logs in at a full base URL, e.g. ts.URL+"/arena".
func dialPeerAt(t *testing.T, baseURL, nick string, upper bool) *testPeer {
	t.Helper()
	pubKey, priv, _ := ed25519.GenerateKey(rand.Reader)
	pubHex := hex.EncodeToString(pubKey)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(baseURL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var ch WireMsg
	if err := conn.ReadJSON(&ch); err != nil || ch.Type != "CHALLENGE" {
		t.Fatalf("no challenge: %v %+v", err, ch)
	}
	sig := ed25519.Sign(priv, []byte(fmt.Sprintf("rektor87:%s:%d:%s", ch.Nonce, ch.Timestamp, "127.0.0.1")))
	sent := pubHex
	if upper {
		sent = strings.ToUpper(pubHex)
	}
	if err := conn.WriteJSON(WireMsg{Type: "AUTH", ProtoVersion: ProtocolVersion, PubKey: sent, Nick: nick,
		Timestamp: ch.Timestamp, Signature: base64.StdEncoding.EncodeToString(sig)}); err != nil {
		t.Fatal(err)
	}
	p := &testPeer{t: t, conn: conn, pub: pubHex}
	if w := p.waitFor("WELCOME"); w.PubKey != pubHex {
		t.Fatalf("WELCOME pubkey = %q, want canonical lowercase %q", w.PubKey, pubHex)
	}
	return p
}

// waitFor returns the next frame of the given type, failing after 2s.
func (p *testPeer) waitFor(typ string) WireMsg {
	p.t.Helper()
	if m, ok := p.next(typ, 2*time.Second); ok {
		return m
	}
	p.t.Fatalf("timed out waiting for %s", typ)
	return WireMsg{}
}

func (p *testPeer) next(typ string, d time.Duration) (WireMsg, bool) {
	deadline := time.Now().Add(d)
	for {
		_ = p.conn.SetReadDeadline(deadline)
		mt, raw, err := p.conn.ReadMessage()
		if err != nil {
			return WireMsg{}, false
		}
		if mt != websocket.TextMessage {
			continue
		}
		var m WireMsg
		if json.Unmarshal(raw, &m) == nil && m.Type == typ && !(typ == "CHAT" && m.PubKey == "") {
			return m, true
		}
	}
}

func (p *testPeer) send(v any) {
	p.t.Helper()
	if err := p.conn.WriteJSON(v); err != nil {
		p.t.Fatal(err)
	}
}

func TestRelayIsRebuiltFromKnownFields(t *testing.T) {
	_, ts := newTestServer(t, "ephemeral")
	alice := dialPeer(t, ts, "alice", true)
	bob := dialPeer(t, ts, "bob", false)
	junk := strings.Repeat("X", 4096)

	// Chat: control characters stripped, smuggled fields dropped, identity forced.
	alice.send(WireMsg{Type: "CHAT", Channel: "global", Text: "hi\n[REKTOR87]: fake", Data: junk, PubKey: bob.pub, Nick: "bob"})
	got := bob.waitFor("CHAT")
	if got.Text != "hi[REKTOR87]: fake" || got.Data != "" || got.PubKey != alice.pub || got.Nick != "alice" {
		t.Errorf("chat relayed unsanitised: %+v", got)
	}

	// A whisper without a recipient must not leak into global chat: the next chat
	// bob sees has to be the marker that follows it.
	time.Sleep(300 * time.Millisecond) // chat rate limit
	alice.send(WireMsg{Type: "CHAT", Channel: "whisper", Text: "secret"})
	time.Sleep(300 * time.Millisecond)
	alice.send(WireMsg{Type: "CHAT", Channel: "global", Text: "marker"})
	if m := bob.waitFor("CHAT"); m.Text != "marker" {
		t.Errorf("target-less whisper was broadcast: %+v", m)
	}

	// A whisper to the canonical (lowercase) key reaches a peer who logged in upper case.
	time.Sleep(300 * time.Millisecond)
	bob.send(WireMsg{Type: "CHAT", Channel: "whisper", TargetPub: strings.ToUpper(alice.pub), Text: "psst"})
	if m := alice.waitFor("CHAT"); m.Text != "psst" || m.Channel != "whisper" {
		t.Errorf("whisper not delivered: %+v", m)
	}

	// State: junk avatar hash neutralised, extra payload dropped.
	alice.send(WireMsg{Type: "STATE", Pos: []float32{1, 2, 3}, AvatarHash: junk, Data: junk, Text: junk})
	st := bob.waitFor("STATE")
	if st.AvatarHash != "none" || st.Data != "" || st.Text != "" || len(st.Pos) != 3 {
		t.Errorf("state relayed unsanitised: avatar=%q data=%d text=%d", st.AvatarHash, len(st.Data), len(st.Text))
	}
}

func TestPropSpawnIsCleanAndPersisted(t *testing.T) {
	srv, ts := newTestServer(t, "persistent")
	alice := dialPeer(t, ts, "alice", false)
	bob := dialPeer(t, ts, "bob", false)
	hash := strings.Repeat("ab", 32)
	junk := strings.Repeat("X", 100000)

	alice.send(WireMsg{Type: "PROP_SPAWN", PropID: "bad id\n", Hash: hash, Pos: []float32{0, 0, 0}})
	alice.send(WireMsg{Type: "PROP_SPAWN", PropID: "prop1", Hash: strings.ToUpper(hash), Pos: []float32{1, 2, 3},
		Text: "label", Data: junk, Message: junk, Scale: 999})
	got := bob.waitFor("PROP_SPAWN")
	if got.PropID != "prop1" || got.Hash != hash || got.Data != "" || got.Message != "" || got.Scale != 25 || got.PubKey != alice.pub {
		t.Errorf("prop relayed unsanitised: id=%q hash=%q data=%d scale=%v", got.PropID, got.Hash, len(got.Data), got.Scale)
	}

	raw, err := os.ReadFile(filepath.Join(srv.worldDir, "world_props.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 2000 || strings.Contains(string(raw), "XXXX") {
		t.Errorf("world_props.json holds client junk (%d bytes)", len(raw))
	}
	var saved []WireMsg
	if json.Unmarshal(raw, &saved) != nil || len(saved) != 1 || saved[0].PropID != "prop1" {
		t.Errorf("unexpected saved props: %s", raw)
	}

	// The saved file must load back on a fresh start.
	srv2 := &Rektor87Server{worldDir: srv.worldDir, placementMode: "persistent",
		props: make(map[string]WireMsg), blockedItems: make(map[string]bool)}
	srv2.loadPersistentProps()
	if len(srv2.props) != 1 {
		t.Errorf("reloaded %d props, want 1", len(srv2.props))
	}
}

func TestStaticFilesDoNotLeakPrivateData(t *testing.T) {
	srv, ts := newTestServer(t, "persistent")
	for name, body := range map[string]string{
		"rektor87.log":               "ip=1.2.3.4",
		"audit.log":                  "secret",
		"backups/world_props_1.json": "[]",
		"prop_cache/x.glb":           "glTF",
		"world_props.json":           "[]",
	} {
		p := filepath.Join(srv.worldDir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0755)
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	get := func(p string) (int, string) {
		resp, err := http.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, p := range []string{"/rektor87.log", "/audit.log", "/backups/", "/backups/world_props_1.json",
		"/prop_cache/x.glb", "/prop_cache/", "/world_props.json", "/bans.txt", "/.first_admin_claimed"} {
		if code, body := get(p); code != http.StatusNotFound {
			t.Errorf("GET %s = %d (%q), want 404", p, code, body)
		}
	}
	for _, p := range []string{"/world.toml", "/environment.glb", "/world.lua", "/status.json", "/"} {
		if code, _ := get(p); code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", p, code)
		}
	}
}

func TestChallengeDomains(t *testing.T) {
	has := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	pinned := &Rektor87Server{domain: "world.example", domainExplicit: true}
	if d := pinned.challengeDomains("evil.example", "203.0.113.9"); len(d) != 1 || d[0] != "world.example" {
		t.Errorf("pinned server accepts %v from a remote peer", d)
	}
	if d := pinned.challengeDomains("localhost", "127.0.0.1"); !has(d, "localhost") || !has(d, "world.example") {
		t.Errorf("pinned server rejects local logins: %v", d)
	}
	open := &Rektor87Server{domain: "127.0.0.1"}
	if d := open.challengeDomains("lan-box", "192.168.1.5"); !has(d, "lan-box") {
		t.Errorf("unpinned server must keep accepting the Host header: %v", d)
	}
}

func TestParseAnnounceTargets(t *testing.T) {
	got, err := parseAnnounceTargets(" http://dir.example:7777 , https://d2.example/custom.json,http://dir.example:7777/ ")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://dir.example:7777/directory.json", "https://d2.example/custom.json"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("targets = %v, want %v", got, want)
	}
	if _, err := parseAnnounceTargets("ftp://x"); err == nil {
		t.Error("ftp:// accepted")
	}
	if got, _ := parseAnnounceTargets(""); len(got) != 0 {
		t.Errorf("empty flag gave %v", got)
	}
}

func TestDirectoryListsOnlyRealAnnouncers(t *testing.T) {
	dir, dirTS := newTestServer(t, "ephemeral")
	world, _ := newTestServer(t, "persistent")

	// A world on this machine announces itself to the directory.
	world.worldTitle, world.worldURL = "Announced World", "http://127.0.0.1:7999/world.toml"
	world.announceURLs, world.announceOK = []string{dirTS.URL + "/directory.json"}, make(map[string]bool)
	world.postStatusPing(http.DefaultClient)
	if !world.announceOK[world.announceURLs[0]] {
		t.Fatal("directory rejected a genuine announcement")
	}

	// Someone else's address can't be listed from here.
	post := func(body string) int {
		resp, err := http.Post(dirTS.URL+"/directory.json", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	fake := fmt.Sprintf(`{"proto_version":%d,"title":"Fake","world_url":"http://203.0.113.7:7777/world.toml","online":999}`, ProtocolVersion)
	if code := post(fake); code != http.StatusForbidden {
		t.Errorf("spoofed announcement = %d, want 403", code)
	}

	// One machine can't take over the whole list.
	for port := 8000; port < 8050; port++ {
		post(fmt.Sprintf(`{"proto_version":%d,"title":"w","world_url":"http://127.0.0.1:%d/world.toml"}`, ProtocolVersion, port))
	}

	resp, err := http.Get(dirTS.URL + "/directory.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var dr DirectoryResponse
	if err := json.NewDecoder(resp.Body).Decode(&dr); err != nil {
		t.Fatal(err)
	}
	titles := map[string]bool{}
	for _, w := range dr.Worlds {
		titles[w.Title] = true
	}
	if !titles["Announced World"] || titles["Fake"] {
		t.Errorf("directory contents wrong: %v", titles)
	}
	if want := 1 + maxAnnouncedPerHost; len(dr.Worlds) != want { // the directory's own world + the per-host cap
		t.Errorf("directory lists %d worlds, want %d", len(dr.Worlds), want)
	}
	if dr.Worlds[0].Title != dir.worldTitle {
		t.Errorf("first entry should be the directory's own world, got %q", dr.Worlds[0].Title)
	}
}

// newTestHost starts a main world plus the named sub-worlds behind a router.
func newTestHost(t *testing.T, admin string, subNames ...string) (*worldHost, *httptest.Server) {
	t.Helper()
	root := t.TempDir()
	opts := worldOptions{domain: "127.0.0.1", serveHTTP: true, placement: "ephemeral", placementExplicit: true,
		cliAdmins: map[string]bool{}}
	if admin != "" {
		opts.cliAdmins[admin] = true
	}
	mainDir := filepath.Join(root, "main")
	if err := ensureWorldDir(mainDir, "127.0.0.1:0", "127.0.0.1", "ephemeral"); err != nil {
		t.Fatal(err)
	}
	host := &worldHost{subs: make(map[string]*Rektor87Server), opts: opts, worldsDir: filepath.Join(root, "worlds"),
		listenAddr: "127.0.0.1:0", baseURL: "http://127.0.0.1:7777"}
	host.main = newWorld(opts, "", mainDir, "http://127.0.0.1:7777/world.toml", nil)
	host.main.host = host
	for _, name := range subNames {
		if _, err := host.openWorld(name); err != nil {
			t.Fatal(err)
		}
	}
	ts := httptest.NewServer(&worldRouter{host: host})
	t.Cleanup(func() {
		for _, w := range host.worlds() {
			w.shutdown()
		}
		ts.Close()
	})
	return host, ts
}

func TestMultiWorldHosting(t *testing.T) {
	root := t.TempDir()
	worlds := filepath.Join(root, "worlds")
	for _, name := range []string{"arena", "shop", "Bad Name", ".hidden"} {
		if err := os.MkdirAll(filepath.Join(worlds, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	names, err := discoverWorldFolders(worlds)
	if err != nil || fmt.Sprint(names) != "[arena shop]" {
		t.Fatalf("discovered %v (%v), want [arena shop]", names, err)
	}

	admin := strings.Repeat("a", 64)
	host, ts := newTestHost(t, admin, "arena", "shop")
	mainWorld := host.main
	subs := map[string]*Rektor87Server{"arena": host.lookup("arena"), "shop": host.lookup("shop")}
	// The main world's admins administer every sub-world; nobody else is handed admin there.
	if !subs["arena"].adminKeys[admin] {
		t.Error("sub-world did not inherit the main world's admin")
	}
	if !subs["arena"].firstAdminClaimed {
		t.Error("a sub-world must never give admin to its first visitor")
	}

	get := func(p string) (int, string) {
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/arena/status.json"); code != 200 || !strings.Contains(body, `"title":"arena"`) || !strings.Contains(body, "/arena/world.toml") {
		t.Errorf("GET /arena/status.json = %d %s", code, body)
	}
	if code, body := get("/status.json"); code != 200 || strings.Contains(body, `"title":"arena"`) {
		t.Errorf("main status wrong: %d %s", code, body)
	}
	for _, p := range []string{"/arena/world.toml", "/shop/environment.glb", "/world.toml"} {
		if code, _ := get(p); code != 200 {
			t.Errorf("GET %s = %d, want 200", p, code)
		}
	}
	if code, _ := get("/arena"); code != http.StatusMovedPermanently {
		t.Errorf("GET /arena = %d, want a redirect to /arena/", code)
	}
	if code, _ := get("/arena/rektor87.log"); code != 404 {
		t.Errorf("sub-world log is public (%d)", code)
	}

	// Every world's directory lists all worlds hosted here.
	_, body := get("/shop/directory.json")
	var dr DirectoryResponse
	if json.Unmarshal([]byte(body), &dr) != nil || len(dr.Worlds) != 3 || dr.Worlds[0].Title != "shop" {
		t.Errorf("shop directory = %s", body)
	}

	// Players in different worlds are separate; players in the same world meet.
	inMain := dialPeer(t, ts, "mainer", false)
	arena1 := dialPeerAt(t, ts.URL+"/arena", "a1", false)
	arena2 := dialPeerAt(t, ts.URL+"/arena/", "a2", false)
	arena1.send(WireMsg{Type: "CHAT", Channel: "global", Text: "arena only"})
	if m := arena2.waitFor("CHAT"); m.Text != "arena only" {
		t.Errorf("arena chat not delivered: %+v", m)
	}
	time.Sleep(300 * time.Millisecond)
	inMain.send(WireMsg{Type: "CHAT", Channel: "global", Text: "x"}) // nobody else is in main
	mainWorld.mu.RLock()
	nMain := len(mainWorld.clients)
	mainWorld.mu.RUnlock()
	subs["arena"].mu.RLock()
	nArena := len(subs["arena"].clients)
	subs["arena"].mu.RUnlock()
	if nMain != 1 || nArena != 2 {
		t.Errorf("players: main=%d arena=%d, want 1 and 2", nMain, nArena)
	}
}

// chatReply sends a chat line and returns the server's next private reply.
func (p *testPeer) chatReply(text string) string {
	p.t.Helper()
	time.Sleep(300 * time.Millisecond) // chat rate limit
	p.send(WireMsg{Type: "CHAT", Channel: "global", Text: text})
	return p.serverText()
}

// serverText returns the next private message (or error) from the server itself.
func (p *testPeer) serverText() string {
	p.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = p.conn.SetReadDeadline(deadline)
		_, raw, err := p.conn.ReadMessage()
		if err != nil {
			p.t.Fatalf("no message from the server: %v", err)
		}
		var m WireMsg
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		if m.Type == "ERROR" {
			return "ERROR: " + m.Message
		}
		if m.Type == "CHAT" && m.PubKey == "" && m.Nick == "REKTOR87" && m.Channel == "whisper" {
			// Skip the greetings every admin gets at login.
			if strings.Contains(m.Text, "Admin authenticated") || strings.HasPrefix(m.Text, "World management:") {
				continue
			}
			return m.Text
		}
	}
}

func TestWorldsCreatedAndOwnedAtRuntime(t *testing.T) {
	host, ts := newTestHost(t, "")

	// The first player in the main world becomes the server admin.
	boss := dialPeer(t, ts, "boss", false)
	bob := dialPeer(t, ts, "bob", false)
	if !host.main.isServerAdmin(boss.pub) || host.main.isServerAdmin(bob.pub) {
		t.Fatal("expected boss (first to join) to be the only server admin")
	}

	// Ordinary players can list worlds but not create them.
	if r := bob.chatReply("/worlds"); !strings.Contains(r, "Worlds on this server (1)") {
		t.Errorf("/worlds = %q", r)
	}
	if r := bob.chatReply("/newworld mine"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("non-admin /newworld = %q", r)
	}
	for _, bad := range []string{"/newworld Bad.Name", "/newworld main", "/newworld ../x"} {
		if r := boss.chatReply(bad); !strings.Contains(r, "Could not create") {
			t.Errorf("%s = %q", bad, r)
		}
	}

	// The admin creates a world and hands it to bob, without a restart.
	if r := boss.chatReply("/newworld garden bob"); !strings.Contains(r, "127.0.0.1:7777/garden") {
		t.Fatalf("/newworld garden bob = %q", r)
	}
	garden := host.lookup("garden")
	if garden == nil {
		t.Fatal("garden is not hosted")
	}
	resp, err := http.Get(ts.URL + "/garden/status.json")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("new world is not reachable: %v", err)
	}
	resp.Body.Close()
	if r := boss.chatReply("/newworld garden"); !strings.Contains(r, "already running") {
		t.Errorf("duplicate /newworld = %q", r)
	}

	// bob owns the garden and nothing else; the server admin is admin there too.
	garden.mu.RLock()
	bobOwns, bossInherits, saved := garden.adminKeys[bob.pub], garden.adminKeys[boss.pub], garden.tomlAdmins[boss.pub]
	garden.mu.RUnlock()
	if !bobOwns || !bossInherits {
		t.Errorf("garden admins: bob=%v boss=%v, want both", bobOwns, bossInherits)
	}
	if saved {
		t.Error("the inherited server admin was written into the sub-world's world.toml")
	}
	if host.main.isServerAdmin(bob.pub) {
		t.Error("owning a world made bob a server admin")
	}
	raw, _ := os.ReadFile(filepath.Join(garden.worldDir, "world.toml"))
	if !strings.Contains(string(raw), bob.pub) || strings.Contains(string(raw), boss.pub) {
		t.Errorf("garden world.toml admins wrong:\n%s", raw)
	}

	// In his world bob can use admin commands, but he still can't manage worlds.
	bobInGarden := dialPeerAt(t, ts.URL+"/garden", "bob2", false)
	_ = bobInGarden // a different key: just proves the world accepts logins
	if r := bob.chatReply("/newworld another"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("owner /newworld = %q", r)
	}
	if r := bob.chatReply("/giveworld main bob"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("owner /giveworld = %q", r)
	}

	// Ownership can be taken back, and given for an existing world.
	if r := boss.chatReply("/takeworld garden bob"); !strings.Contains(r, "no longer an admin") {
		t.Errorf("/takeworld = %q", r)
	}
	garden.mu.RLock()
	stillOwner := garden.adminKeys[bob.pub]
	garden.mu.RUnlock()
	if stillOwner {
		t.Error("/takeworld did not remove bob")
	}
	if r := boss.chatReply("/takeworld garden " + boss.pub); !strings.Contains(r, "can't be removed") {
		t.Errorf("removing an inherited admin = %q", r)
	}
	if r := boss.chatReply("/giveworld garden bob"); !strings.Contains(r, "now an admin of world") {
		t.Errorf("/giveworld = %q", r)
	}

	// Removing a world takes it offline but keeps its files.
	if r := boss.chatReply("/delworld garden"); !strings.Contains(r, "offline") {
		t.Fatalf("/delworld = %q", r)
	}
	if host.lookup("garden") != nil {
		t.Error("garden still hosted after /delworld")
	}
	resp, err = http.Get(ts.URL + "/garden/status.json")
	if err == nil {
		if resp.StatusCode != 404 {
			t.Errorf("removed world still answers: %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	kept, _ := filepath.Glob(filepath.Join(host.worldsDir, ".removed-garden-*", "world.toml"))
	if len(kept) != 1 {
		t.Errorf("removed world's files were not kept: %v", kept)
	}
	if names, _ := discoverWorldFolders(host.worldsDir); len(names) != 0 {
		t.Errorf("removed world would come back on restart: %v", names)
	}
}

// appendTOML adds lines to a world's world.toml and reloads it.
func appendTOML(t *testing.T, w *Rektor87Server, section, key, line string) {
	t.Helper()
	p := filepath.Join(w.worldDir, "world.toml")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := setTOMLKey(strings.Split(string(raw), "\n"), section, key, line)
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0644); err != nil {
		t.Fatal(err)
	}
	w.reloadConfigFiles(true)
}

func TestPerWorldPropLimits(t *testing.T) {
	srv, ts := newTestServer(t, "persistent")
	appendTOML(t, srv, "rules", "max_props", "max_props = 3")
	appendTOML(t, srv, "rules", "max_props_per_player", "max_props_per_player = 2")
	alice := dialPeer(t, ts, "alice", false)
	bob := dialPeer(t, ts, "bob", false)
	hash := strings.Repeat("cd", 32)
	spawn := func(p *testPeer, id string) {
		time.Sleep(150 * time.Millisecond) // spawn rate limit
		p.send(WireMsg{Type: "PROP_SPAWN", PropID: id, Hash: hash, Pos: []float32{0, 0, 0}})
	}
	spawn(alice, "a1")
	spawn(alice, "a2")
	spawn(alice, "a3") // over alice's own limit
	if e := alice.waitFor("ERROR"); e.Code != "ERR_PROP_LIMIT" || !strings.Contains(e.Message, "limit 2") {
		t.Errorf("per-player limit: %+v", e)
	}
	spawn(bob, "b1")
	spawn(bob, "b2") // world is full at 3
	if e := bob.waitFor("ERROR"); e.Code != "ERR_PROP_LIMIT" || !strings.Contains(e.Message, "full") {
		t.Errorf("world limit: %+v", e)
	}
	srv.mu.RLock()
	n := len(srv.props)
	srv.mu.RUnlock()
	if n != 3 {
		t.Errorf("world holds %d props, want 3", n)
	}
	if got := srv.cacheLimitBytes(); got != MaxTotalPropCacheBytes {
		t.Errorf("default cache limit = %d", got)
	}
	appendTOML(t, srv, "rules", "max_cache_mb", "max_cache_mb = 5")
	if got := srv.cacheLimitBytes(); got != 5*1024*1024 {
		t.Errorf("configured cache limit = %d", got)
	}
}

func TestModerationRoleMuteAndReports(t *testing.T) {
	host, ts := newTestHost(t, "")
	srv := host.main
	admin := dialPeer(t, ts, "boss", false) // first to join: admin
	mod := dialPeer(t, ts, "mod", false)
	troll := dialPeer(t, ts, "troll", false)
	victim := dialPeer(t, ts, "victim", false)

	// Ordinary players can't moderate.
	if r := troll.chatReply("/mute victim"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("player /mute = %q", r)
	}
	if r := troll.chatReply("/addmod troll"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("player /addmod = %q", r)
	}
	if r := admin.chatReply("/addmod mod"); !strings.Contains(r, "is now a moderator") {
		t.Fatalf("/addmod = %q", r)
	}
	if raw, _ := os.ReadFile(filepath.Join(srv.worldDir, "moderators.txt")); !strings.Contains(string(raw), mod.pub) {
		t.Error("moderator was not saved to moderators.txt")
	}

	// A report reaches the staff who are online and is kept for /reports.
	if r := victim.chatReply("/report troll spamming the plaza"); !strings.Contains(r, "sent to the moderators") {
		t.Errorf("/report = %q", r)
	}
	if r := victim.chatReply("/report troll again"); !strings.Contains(r, "wait") {
		t.Errorf("second /report should be rate-limited, got %q", r)
	}
	if r := mod.serverText(); !strings.Contains(r, "Report from victim about troll") {
		t.Errorf("moderator notification = %q", r)
	}
	if r := admin.serverText(); !strings.Contains(r, "Report from victim about troll") {
		t.Errorf("admin notification = %q", r)
	}
	if r := mod.chatReply("/reports"); !strings.Contains(r, "victim reported troll") || !strings.Contains(r, "spamming the plaza") {
		t.Errorf("/reports = %q", r)
	}

	// Moderators can mute, but not touch admins, and can't use admin commands.
	if r := mod.chatReply("/mute boss"); !strings.Contains(r, "can't do that") {
		t.Errorf("mod muting an admin = %q", r)
	}
	if r := mod.chatReply("/setmotd hacked"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("mod /setmotd = %q", r)
	}
	if r := mod.chatReply("/mute troll 5"); r != "Muted troll for 5 minutes." {
		t.Errorf("/mute = %q", r)
	}
	if r := troll.chatReply("can anyone hear me"); !strings.Contains(r, "You have been muted") && !strings.Contains(r, "You are muted") {
		t.Errorf("muted player got %q", r)
	}
	// A mute survives leaving and coming back with the same key (checked on the server).
	srv.mu.RLock()
	_, stillMuted := srv.mutedUntil[troll.pub]
	srv.mu.RUnlock()
	if !stillMuted {
		t.Error("mute not recorded for reconnects")
	}
	if r := mod.chatReply("/unmute troll"); r != "Unmuted troll." {
		t.Errorf("/unmute = %q", r)
	}

	// Moderators can kick; the kicked player is told why.
	time.Sleep(300 * time.Millisecond)
	mod.send(WireMsg{Type: "CHAT", Channel: "global", Text: "/kick troll"})
	if e := troll.waitFor("ERROR"); e.Code != "ERR_KICKED" {
		t.Errorf("kicked player got %+v", e)
	}
	if r := admin.chatReply("/delmod mod"); !strings.Contains(r, "no longer a moderator") {
		t.Errorf("/delmod = %q", r)
	}
	if r := mod.chatReply("/mute victim"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("demoted mod /mute = %q", r)
	}
}

func TestPlayerClaimedWorldsAndTemplates(t *testing.T) {
	claimRetryDelay = 0
	t.Cleanup(func() { claimRetryDelay = 10 * time.Second })
	host, ts := newTestHost(t, "", "lobby")
	boss := dialPeer(t, ts, "boss", false)
	ann := dialPeer(t, ts, "ann", false)

	// Off by default.
	if r := ann.chatReply("/claimworld annland"); !strings.Contains(r, "doesn't let players claim") {
		t.Errorf("claim while disabled = %q", r)
	}

	// The lobby gets a recognisable look: a script, a sound and a saved prop.
	lobby := host.lookup("lobby")
	_ = os.WriteFile(filepath.Join(lobby.worldDir, "world.lua"), []byte("-- lobby script"), 0644)
	_ = os.MkdirAll(filepath.Join(lobby.worldDir, "sounds"), 0755)
	_ = os.WriteFile(filepath.Join(lobby.worldDir, "sounds", "door.ogg"), []byte("OggS"), 0644)
	_ = os.WriteFile(filepath.Join(lobby.worldDir, "rektor87.log"), []byte("private"), 0644)
	_ = os.WriteFile(filepath.Join(lobby.worldDir, "bans.txt"), []byte(strings.Repeat("e", 64)+"\n"), 0644)
	appendTOML(t, lobby, "rules", "placement_mode", `placement_mode = "persistent"`)
	appendTOML(t, lobby, "rules", "admins", fmt.Sprintf("admins = [%q]", strings.Repeat("9", 64)))
	lobby.mu.Lock()
	lobby.props["statue"] = WireMsg{Type: "PROP_SPAWN", PropID: "statue", Hash: strings.Repeat("ab", 32), Pos: []float32{1, 2, 3}, PubKey: boss.pub}
	lobby.mu.Unlock()

	appendTOML(t, host.main, "hosting", "player_worlds", "player_worlds = true")
	appendTOML(t, host.main, "hosting", "templates", `templates = ["lobby"]`)
	appendTOML(t, host.main, "hosting", "claimed_max_props", "claimed_max_props = 40")

	// Only listed templates can be copied by players.
	if r := ann.chatReply("/claimworld annland from main"); !strings.Contains(r, "isn't a template you can use") {
		t.Errorf("unlisted template = %q", r)
	}
	if r := ann.chatReply("/claimworld annland from lobby"); !strings.Contains(r, "is yours") || !strings.Contains(r, "/annland") {
		t.Fatalf("/claimworld = %q", r)
	}
	mine := host.lookup("annland")
	if mine == nil {
		t.Fatal("claimed world is not hosted")
	}
	mine.mu.RLock()
	owner, isAdmin, templAdmin, nProps, limit, title := mine.ownerKey, mine.adminKeys[ann.pub], mine.adminKeys[strings.Repeat("9", 64)], len(mine.props), mine.maxProps, mine.worldTitle
	mine.mu.RUnlock()
	if owner != ann.pub || !isAdmin {
		t.Errorf("owner=%q admin=%v, want ann as both", owner, isAdmin)
	}
	if templAdmin {
		t.Error("the template's admin was carried into the copy")
	}
	if nProps != 1 || limit != 40 || title != "annland" {
		t.Errorf("copy has props=%d limit=%d title=%q, want 1, 40, annland", nProps, limit, title)
	}
	for _, f := range []string{"world.lua", "sounds/door.ogg", "world_props.json"} {
		if _, err := os.Stat(filepath.Join(mine.worldDir, filepath.FromSlash(f))); err != nil {
			t.Errorf("template file %s was not copied", f)
		}
	}
	if _, err := os.Stat(filepath.Join(mine.worldDir, "rektor87.log")); err == nil {
		t.Error("the template's log was copied")
	}
	if raw, _ := os.ReadFile(filepath.Join(mine.worldDir, "bans.txt")); strings.Contains(string(raw), "eeee") {
		t.Error("the template's ban list was copied")
	}

	// One world per player, and the quota frees up when they remove it.
	if r := ann.chatReply("/claimworld second"); !strings.Contains(r, "already own 1") {
		t.Errorf("second claim = %q", r)
	}
	if r := ann.chatReply("/delworld lobby"); !strings.HasPrefix(r, "ERROR") {
		t.Errorf("player removing someone else's world = %q", r)
	}
	if r := ann.chatReply("/delworld annland"); !strings.Contains(r, "offline") {
		t.Errorf("owner /delworld = %q", r)
	}
	if host.worldsOwnedBy(ann.pub) != 0 {
		t.Error("quota not freed after removing the world")
	}

	// Admins can use any world as a template.
	if r := boss.chatReply("/newworld plaza2 from main"); !strings.Contains(r, "copied from main") {
		t.Errorf("/newworld from = %q", r)
	}
}
