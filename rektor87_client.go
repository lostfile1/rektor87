package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/BurntSushi/toml"
	rl "github.com/gen2brain/raylib-go/raylib"
	"github.com/gorilla/websocket"
	lua "github.com/yuin/gopher-lua"
)

const (
	ProtocolVersion    = 1
	MaxDefaultEnvBytes = 25 * 1024 * 1024
)

var quietModeFlag atomic.Bool

var fastHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
	},
}

func logStage(stage string, since time.Time) {
	log.Printf("[TIMING] %-26s +%dms", stage, time.Since(since).Milliseconds())
}

func sanitizeText(s string, maxLen int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r < 32 || r == 127 {
			continue
		}
		if r > 126 {
			switch r {
			case '\u2014', '\u2013', '\u2012', '\u2015':
				b.WriteByte('-')
				count++
			case '\u2022', '\u00b7', '\u25cf':
				b.WriteByte('*')
				count++
			case '\u2192', '\u2794':
				b.WriteString("->")
				count += 2
			case '\u2026':
				b.WriteString("...")
				count += 3
			case '\u2018', '\u2019':
				b.WriteByte('\'')
				count++
			case '\u201c', '\u201d':
				b.WriteByte('"')
				count++
			case '\U0001F600', '\U0001F603', '\U0001F604', '\U0001F642':
				b.WriteString(":)")
				count += 2
			case '\U0001F602', '\U0001F923':
				b.WriteString(":'D")
				count += 3
			case '\U0001F609':
				b.WriteString(";)")
				count += 2
			case '\U0001F618', '\u2764', '\U0001F497':
				b.WriteString("<3")
				count += 2
			case '\U0001F44D', '\U0001F44C':
				b.WriteString("[+1]")
				count += 4
			case '\U0001F44E':
				b.WriteString("[-1]")
				count += 4
			case '\U0001F525':
				b.WriteString("[FIRE]")
				count += 6
			case '\U0001F480', '\u2620':
				b.WriteString("[SKULL]")
				count += 7
			case '\U0001F47B':
				b.WriteString("[GHOST]")
				count += 7
			case '\u26A1':
				b.WriteString("[ZAP]")
				count += 5
			case '\U0001F3B5', '\U0001F3B6':
				b.WriteString("[♪]")
				count += 3
			case '\U0001F3AE':
				b.WriteString("[GAME]")
				count += 6
			case '\U0001F680':
				b.WriteString("[WARP]")
				count += 6
			case '\u26A0':
				b.WriteString("[WARN]")
				count += 6
			}
			if maxLen > 0 && count >= maxLen {
				break
			}
			continue
		}
		b.WriteRune(r)
		count++
		if maxLen > 0 && count >= maxLen {
			break
		}
	}
	return b.String()
}

func expandEmojiShortcodes(s string) string {
	replacer := strings.NewReplacer(
		":fire:", "[FIRE]",
		":skull:", "[SKULL]",
		":ghost:", "[GHOST]",
		":zap:", "[ZAP]",
		":heart:", "<3",
		":+1:", "[+1]",
		":-1:", "[-1]",
		":smile:", ":)",
		":wink:", ";)",
		":lol:", ":'D",
		":music:", "[♪]",
		":warp:", "[WARP]",
	)
	return replacer.Replace(s)
}

func lerpAngleDeg(a, b, t float32) float32 {
	diff := float32(math.Mod(float64(b-a+540.0), 360.0) - 180.0)
	return a + diff*t
}

// --- Built-in Ed25519 Identity & Asset Licensing ---

type Keypair struct {
	PubKey  ed25519.PublicKey
	PrivKey ed25519.PrivateKey
	pubHex  string
}

type AssetLicense struct {
	AssetHash    string `json:"asset_hash"`
	CreatorPub   string `json:"creator_pub"`
	OwnerPub     string `json:"owner_pub"`
	Transferable bool   `json:"transferable"`
	IssuedAt     int64  `json:"issued_at"`
	Signature    string `json:"signature"`
}

func (lic *AssetLicense) canonicalBytes() []byte {
	return []byte(fmt.Sprintf("rektor87-lic:%s:%s:%s:%v:%d",
		strings.ToLower(lic.AssetHash),
		strings.ToLower(lic.CreatorPub),
		strings.ToLower(lic.OwnerPub),
		lic.Transferable,
		lic.IssuedAt,
	))
}

func (lic *AssetLicense) Verify(expectedHash, expectedOwner string) error {
	if lic == nil {
		return fmt.Errorf("missing license")
	}
	if !strings.EqualFold(lic.AssetHash, expectedHash) {
		return fmt.Errorf("license asset_hash mismatch")
	}
	if !strings.EqualFold(lic.OwnerPub, expectedOwner) {
		return fmt.Errorf("license owner_pub does not match local identity")
	}
	pubB, err := hex.DecodeString(lic.CreatorPub)
	if err != nil || len(pubB) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid creator_pub")
	}
	sigB, err := base64.StdEncoding.DecodeString(lic.Signature)
	if err != nil || len(sigB) != ed25519.SignatureSize {
		return fmt.Errorf("invalid license signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubB), lic.canonicalBytes(), sigB) {
		return fmt.Errorf("Ed25519 license signature verification failed")
	}
	return nil
}

func loadAssetLicense(path string) (*AssetLicense, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lic AssetLicense
	if err := json.Unmarshal(b, &lic); err != nil {
		return nil, err
	}
	return &lic, nil
}

func saveAssetLicense(path string, lic *AssetLicense) error {
	b, err := json.MarshalIndent(lic, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

func loadOrCreateKeypair(dir string) (*Keypair, error) {
	_ = os.MkdirAll(dir, 0700)
	keyPath := filepath.Join(dir, "identity.key")
	if b, err := os.ReadFile(keyPath); err == nil {
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err == nil && len(raw) == ed25519.SeedSize {
			priv := ed25519.NewKeyFromSeed(raw)
			pub := priv.Public().(ed25519.PublicKey)
			return &Keypair{PubKey: pub, PrivKey: priv, pubHex: hex.EncodeToString(pub)}, nil
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(seed)+"\n"), 0600)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &Keypair{PubKey: pub, PrivKey: priv, pubHex: hex.EncodeToString(pub)}, nil
}

func (kp *Keypair) PubHex() string { return kp.pubHex }

func (kp *Keypair) SignChallenge(nonce string, ts int64, domain string) string {
	msg := fmt.Sprintf("rektor87:%s:%d:%s", nonce, ts, strings.ToLower(strings.TrimSpace(domain)))
	return base64.StdEncoding.EncodeToString(ed25519.Sign(kp.PrivKey, []byte(msg)))
}

func (kp *Keypair) MintAssetLicense(assetHash, ownerPub string, transferable bool) (*AssetLicense, error) {
	if !isValidHex64(assetHash) || !isValidHex64(ownerPub) {
		return nil, fmt.Errorf("invalid 64-char hex hash or owner pubkey")
	}
	lic := &AssetLicense{
		AssetHash:    strings.ToLower(assetHash),
		CreatorPub:   strings.ToLower(kp.pubHex),
		OwnerPub:     strings.ToLower(ownerPub),
		Transferable: transferable,
		IssuedAt:     time.Now().Unix(),
	}
	lic.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(kp.PrivKey, lic.canonicalBytes()))
	return lic, nil
}

func solvePoWChallenge(nonce, pubHex string, bits int) uint64 {
	if bits <= 0 {
		return 0
	}
	if bits > 24 {
		bits = 24
	}
	pubLow := strings.ToLower(strings.TrimSpace(pubHex))
	cleanNonce := strings.TrimSpace(nonce)
	fullBytes := bits / 8
	remBits := bits % 8
	mask := byte(0xFF << (8 - remBits))
	var counter uint64
	for {
		msg := fmt.Sprintf("rektor87-pow:%s:%s:%d", cleanNonce, pubLow, counter)
		sum := sha256.Sum256([]byte(msg))
		ok := true
		for i := 0; i < fullBytes; i++ {
			if sum[i] != 0 {
				ok = false
				break
			}
		}
		if ok && remBits > 0 && (sum[fullBytes]&mask) != 0 {
			ok = false
		}
		if ok {
			return counter
		}
		counter++
	}
}

func fileSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validateGLB(b []byte, maxBytes int) error {
	if len(b) < 20 {
		return fmt.Errorf("GLB too short")
	}
	if maxBytes > 0 && len(b) > maxBytes {
		return fmt.Errorf("GLB exceeds %d bytes", maxBytes)
	}
	if binary.LittleEndian.Uint32(b[0:4]) != 0x46546C67 {
		return fmt.Errorf("invalid GLB header magic")
	}
	jsonLen := int(binary.LittleEndian.Uint32(b[12:16]))
	chunkType := binary.LittleEndian.Uint32(b[16:20])
	if chunkType != 0x4E4F534A || jsonLen <= 0 || 20+jsonLen > len(b) {
		return fmt.Errorf("corrupt glTF JSON chunk")
	}
	return nil
}

func computeLocalHWID(fallbackSeed string) string {
	parts := []string{runtime.GOOS, runtime.GOARCH}
	if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
		parts = append(parts, strings.TrimSpace(hn))
	}
	for _, midPath := range []string{"/etc/machine-id", "/var/db/hostid"} {
		if b, err := os.ReadFile(midPath); err == nil && len(strings.TrimSpace(string(b))) > 0 {
			parts = append(parts, strings.TrimSpace(string(b)))
			break
		}
	}
	if len(parts) <= 2 {
		parts = append(parts, fallbackSeed)
	}
	return fileSHA256([]byte(strings.Join(parts, "|")))
}

// --- World Manifest, Settings & Wire Protocol ---

type WorldPortal struct {
	Name   string    `toml:"name"`
	URL    string    `toml:"url"`
	Pos    []float32 `toml:"pos"`
	Radius float32   `toml:"radius"`
}

type WorldBakedProp struct {
	ID       string    `toml:"id"`
	Hash     string    `toml:"hash"`
	Owner    string    `toml:"owner"`
	Pos      []float32 `toml:"pos"`
	Yaw      float32   `toml:"yaw"`
	Pitch    float32   `toml:"pitch"`
	Roll     float32   `toml:"roll"`
	Scale    float32   `toml:"scale"`
	AnimClip int       `toml:"anim_clip"`
}

type WorldManifest struct {
	World struct {
		Title string    `toml:"title"`
		MOTD  string    `toml:"motd"`
		Spawn []float32 `toml:"spawn"`
	} `toml:"world"`
	Assets struct {
		Environment       string `toml:"environment"`
		EnvironmentSHA256 string `toml:"environment_sha256"`
		Script            string `toml:"script"`
	} `toml:"assets"`
	Rules struct {
		PlacementMode string `toml:"placement_mode"`
		MaxAvatarMB   int    `toml:"max_avatar_mb"`
		MaxItemMB     int    `toml:"max_item_mb"`
	} `toml:"rules"`
	Audio struct {
		StreamURL string `toml:"stream_url"`
		Title     string `toml:"title"`
	} `toml:"audio"`
	Portals []WorldPortal    `toml:"portals"`
	Props   []WorldBakedProp `toml:"props"`
}

type OutfitPreset struct {
	Nick       string `toml:"nick"`
	AvatarHash string `toml:"avatar_hash"`
	AvatarName string `toml:"avatar_name"`
}

type ClientSettings struct {
	Nick          string                  `toml:"nick"`
	AvatarHash    string                  `toml:"avatar_hash"`
	AvatarScale   float32                 `toml:"avatar_scale"`
	LastServer    string                  `toml:"last_server"`
	FOV           float32                 `toml:"fov"`
	MouseSens     float32                 `toml:"mouse_sens"`
	VoiceVolume   float32                 `toml:"voice_volume"`
	AmbientVol    float32                 `toml:"ambient_volume"`
	ShowRadar     bool                    `toml:"show_radar"`
	ShowTags      bool                    `toml:"show_tags"`
	ShowCross     bool                    `toml:"show_crosshair"`
	EnableFog     bool                    `toml:"enable_fog"`
	ShowWaypoint  bool                    `toml:"show_waypoint"`
	PropCollision bool                    `toml:"prop_collision"`
	HorrorMode    bool                    `toml:"horror_mode"`
	HUDTheme      string                  `toml:"hud_theme"`
	SkyTheme      string                  `toml:"sky_theme"`
	CustomThemes  map[string]string       `toml:"custom_themes"`
	CustomSkies   map[string]string       `toml:"custom_skies"`
	StatusTag     string                  `toml:"status_tag"`
	CreatorLocks  map[string]bool         `toml:"creator_locks"`
	BlockedHashes map[string]bool         `toml:"blocked_hashes"`
	IgnoredPeers  map[string]bool         `toml:"ignored_peers"`
	Bookmarks     []string                `toml:"bookmarks"`
	Directories   []string                `toml:"directories"`    // extra directory servers (host:port)
	WorldListURL  string                  `toml:"world_list_url"` // "" = built-in list, "off" = disabled
	WaypointPins  []string                `toml:"waypoint_pins"`
	Outfits       map[string]OutfitPreset `toml:"outfits"`
}

func sanitizeThemeName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

func isValidHexColor(raw string) bool {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "#")
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func normalizeHexColor(raw string) string {
	s := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "#"))
	if len(s) != 6 {
		return ""
	}
	return "#" + s
}

func parseHexColor(raw string, fallback rl.Color) rl.Color {
	if !isValidHexColor(raw) {
		return fallback
	}
	s := strings.TrimPrefix(strings.TrimSpace(raw), "#")
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return fallback
	}
	return rl.NewColor(uint8((v>>16)&0xFF), uint8((v>>8)&0xFF), uint8(v&0xFF), 255)
}

func resolveHUDAccentColor(cfg ClientSettings) rl.Color {
	name := strings.ToLower(strings.TrimSpace(cfg.HUDTheme))
	if hexVal, ok := cfg.CustomThemes[name]; ok {
		return parseHexColor(hexVal, rl.NewColor(56, 189, 248, 255))
	}
	if isValidHexColor(name) {
		return parseHexColor(name, rl.NewColor(56, 189, 248, 255))
	}
	switch name {
	case "amber":
		return rl.NewColor(250, 184, 48, 255)
	case "crimson":
		return rl.NewColor(244, 63, 94, 255)
	case "emerald":
		return rl.NewColor(52, 211, 153, 255)
	case "violet":
		return rl.NewColor(168, 85, 247, 255)
	case "synthwave":
		return rl.NewColor(236, 72, 153, 255)
	default:
		return rl.NewColor(56, 189, 248, 255)
	}
}

func resolveSkyColor(cfg ClientSettings) rl.Color {
	name := strings.ToLower(strings.TrimSpace(cfg.SkyTheme))
	if hexVal, ok := cfg.CustomSkies[name]; ok {
		return parseHexColor(hexVal, rl.NewColor(10, 14, 22, 255))
	}
	if isValidHexColor(name) {
		return parseHexColor(name, rl.NewColor(10, 14, 22, 255))
	}
	switch name {
	case "dusk":
		return rl.NewColor(20, 16, 36, 255)
	case "amber":
		return rl.NewColor(28, 19, 10, 255)
	case "matrix":
		return rl.NewColor(6, 20, 12, 255)
	case "crimson":
		return rl.NewColor(26, 10, 14, 255)
	case "midnight":
		return rl.NewColor(6, 10, 24, 255)
	case "neon":
		return rl.NewColor(24, 9, 32, 255)
	default:
		return rl.NewColor(10, 14, 22, 255)
	}
}

func listAllHUDThemes(cfg ClientSettings) []string {
	list := []string{"cyan", "amber", "crimson", "emerald", "violet", "synthwave"}
	var custom []string
	for k := range cfg.CustomThemes {
		custom = append(custom, k)
	}
	sort.Strings(custom)
	return append(list, custom...)
}

func listAllSkyThemes(cfg ClientSettings) []string {
	list := []string{"void", "dusk", "amber", "matrix", "crimson", "midnight", "neon"}
	var custom []string
	for k := range cfg.CustomSkies {
		custom = append(custom, k)
	}
	sort.Strings(custom)
	return append(list, custom...)
}

func defaultClientSettings() ClientSettings {
	return ClientSettings{
		AvatarScale: 1.0, FOV: 72.0, MouseSens: 0.0025, VoiceVolume: 1.0, AmbientVol: 0.65,
		ShowRadar: true, ShowTags: true, ShowCross: true, EnableFog: true, ShowWaypoint: true, PropCollision: true,
		HUDTheme: "cyan", SkyTheme: "void", StatusTag: "",
		Outfits: make(map[string]OutfitPreset),
	}
}

func loadClientSettings(path string) ClientSettings {
	cfg := defaultClientSettings()
	if b, err := os.ReadFile(path); err == nil {
		_, _ = toml.Decode(string(b), &cfg)
	}
	cfg.AvatarScale = clampFloat32(cfg.AvatarScale, 0.25, 4.0)
	cfg.FOV = clampFloat32(cfg.FOV, 50, 110)
	cfg.MouseSens = clampFloat32(cfg.MouseSens, 0.0005, 0.015)
	cfg.VoiceVolume = clampFloat32(cfg.VoiceVolume, 0.0, 2.0)
	cfg.AmbientVol = clampFloat32(cfg.AmbientVol, 0.0, 1.0)
	if cfg.Outfits == nil {
		cfg.Outfits = make(map[string]OutfitPreset)
	}
	if cfg.CreatorLocks == nil {
		cfg.CreatorLocks = make(map[string]bool)
	}
	if cfg.BlockedHashes == nil {
		cfg.BlockedHashes = make(map[string]bool)
	}
	if cfg.IgnoredPeers == nil {
		cfg.IgnoredPeers = make(map[string]bool)
	}
	if cfg.CustomThemes == nil {
		cfg.CustomThemes = make(map[string]string)
	}
	if cfg.CustomSkies == nil {
		cfg.CustomSkies = make(map[string]string)
	}
	cleanCustomThemes := make(map[string]string)
	for k, v := range cfg.CustomThemes {
		kn := sanitizeThemeName(k)
		if kn != "" && isValidHexColor(v) {
			cleanCustomThemes[kn] = normalizeHexColor(v)
		}
	}
	cfg.CustomThemes = cleanCustomThemes
	cleanCustomSkies := make(map[string]string)
	for k, v := range cfg.CustomSkies {
		kn := sanitizeThemeName(k)
		if kn != "" && isValidHexColor(v) {
			cleanCustomSkies[kn] = normalizeHexColor(v)
		}
	}
	cfg.CustomSkies = cleanCustomSkies

	st := strings.ToLower(strings.TrimSpace(cfg.SkyTheme))
	if _, isCustSky := cfg.CustomSkies[st]; isCustSky || isValidHexColor(st) ||
		st == "void" || st == "dusk" || st == "amber" || st == "matrix" || st == "crimson" || st == "midnight" || st == "neon" {
		if isValidHexColor(st) {
			cfg.SkyTheme = normalizeHexColor(st)
		} else {
			cfg.SkyTheme = st
		}
	} else {
		cfg.SkyTheme = "void"
	}

	ht := strings.ToLower(strings.TrimSpace(cfg.HUDTheme))
	if _, isCustHud := cfg.CustomThemes[ht]; isCustHud || isValidHexColor(ht) ||
		ht == "cyan" || ht == "amber" || ht == "crimson" || ht == "emerald" || ht == "violet" || ht == "synthwave" {
		if isValidHexColor(ht) {
			cfg.HUDTheme = normalizeHexColor(ht)
		} else {
			cfg.HUDTheme = ht
		}
	} else {
		cfg.HUDTheme = "cyan"
	}
	cfg.StatusTag = sanitizeText(expandEmojiShortcodes(strings.TrimSpace(cfg.StatusTag)), 16)
	return cfg
}

func saveClientSettings(path string, cfg ClientSettings) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "nick = %q\navatar_hash = %q\navatar_scale = %.2f\nlast_server = %q\nfov = %.1f\nmouse_sens = %.4f\nvoice_volume = %.2f\nambient_volume = %.2f\nshow_radar = %v\nshow_tags = %v\nshow_crosshair = %v\nenable_fog = %v\nshow_waypoint = %v\nprop_collision = %v\nhorror_mode = %v\nhud_theme = %q\nsky_theme = %q\nstatus_tag = %q\n",
		cfg.Nick, cfg.AvatarHash, cfg.AvatarScale, cfg.LastServer, cfg.FOV, cfg.MouseSens, cfg.VoiceVolume, cfg.AmbientVol, cfg.ShowRadar, cfg.ShowTags, cfg.ShowCross, cfg.EnableFog, cfg.ShowWaypoint, cfg.PropCollision, cfg.HorrorMode, cfg.HUDTheme, cfg.SkyTheme, cfg.StatusTag)
	if len(cfg.Bookmarks) > 0 {
		bq := make([]string, len(cfg.Bookmarks))
		for i, b := range cfg.Bookmarks {
			bq[i] = fmt.Sprintf("%q", b)
		}
		fmt.Fprintf(&sb, "bookmarks = [%s]\n", strings.Join(bq, ", "))
	}
	if len(cfg.Directories) > 0 {
		dq := make([]string, len(cfg.Directories))
		for i, d := range cfg.Directories {
			dq[i] = fmt.Sprintf("%q", d)
		}
		fmt.Fprintf(&sb, "directories = [%s]\n", strings.Join(dq, ", "))
	}
	if strings.TrimSpace(cfg.WorldListURL) != "" {
		fmt.Fprintf(&sb, "world_list_url = %q\n", strings.TrimSpace(cfg.WorldListURL))
	}
	if len(cfg.WaypointPins) > 0 {
		pq := make([]string, len(cfg.WaypointPins))
		for i, p := range cfg.WaypointPins {
			pq[i] = fmt.Sprintf("%q", p)
		}
		fmt.Fprintf(&sb, "waypoint_pins = [%s]\n", strings.Join(pq, ", "))
	}
	if len(cfg.CreatorLocks) > 0 {
		var lkeys []string
		for k := range cfg.CreatorLocks {
			if isValidHex64(k) {
				lkeys = append(lkeys, k)
			}
		}
		sort.Strings(lkeys)
		if len(lkeys) > 0 {
			sb.WriteString("\n[creator_locks]\n")
			for _, k := range lkeys {
				fmt.Fprintf(&sb, "%q = %v\n", k, cfg.CreatorLocks[k])
			}
		}
	}
	if len(cfg.IgnoredPeers) > 0 {
		var ikeys []string
		for k, v := range cfg.IgnoredPeers {
			if v && isValidHex64(k) {
				ikeys = append(ikeys, strings.ToLower(k))
			}
		}
		sort.Strings(ikeys)
		if len(ikeys) > 0 {
			sb.WriteString("\n[ignored_peers]\n")
			for _, k := range ikeys {
				fmt.Fprintf(&sb, "%q = true\n", k)
			}
		}
	}
	if len(cfg.BlockedHashes) > 0 {
		var bkeys []string
		for k, v := range cfg.BlockedHashes {
			if v && isValidHex64(k) {
				bkeys = append(bkeys, strings.ToLower(k))
			}
		}
		sort.Strings(bkeys)
		if len(bkeys) > 0 {
			sb.WriteString("\n[blocked_hashes]\n")
			for _, k := range bkeys {
				fmt.Fprintf(&sb, "%q = true\n", k)
			}
		}
	}
	if len(cfg.CustomThemes) > 0 {
		var tkeys []string
		for k := range cfg.CustomThemes {
			tkeys = append(tkeys, k)
		}
		sort.Strings(tkeys)
		sb.WriteString("\n[custom_themes]\n")
		for _, k := range tkeys {
			fmt.Fprintf(&sb, "%q = %q\n", k, cfg.CustomThemes[k])
		}
	}
	if len(cfg.CustomSkies) > 0 {
		var skeys []string
		for k := range cfg.CustomSkies {
			skeys = append(skeys, k)
		}
		sort.Strings(skeys)
		sb.WriteString("\n[custom_skies]\n")
		for _, k := range skeys {
			fmt.Fprintf(&sb, "%q = %q\n", k, cfg.CustomSkies[k])
		}
	}
	if len(cfg.Outfits) > 0 {
		slots := make([]string, 0, len(cfg.Outfits))
		for k := range cfg.Outfits {
			slots = append(slots, k)
		}
		sort.Strings(slots)
		for _, sl := range slots {
			op := cfg.Outfits[sl]
			fmt.Fprintf(&sb, "\n[outfits.%q]\nnick = %q\navatar_hash = %q\navatar_name = %q\n", sl, op.Nick, op.AvatarHash, op.AvatarName)
		}
	}
	_ = os.WriteFile(path, []byte(sb.String()), 0644)
}

type WireMsg struct {
	Type         string        `json:"type"`
	ProtoVersion int           `json:"proto_version,omitempty"`
	Capabilities []string      `json:"capabilities,omitempty"`
	Nonce        string        `json:"nonce,omitempty"`
	PowBits      int           `json:"pow_bits,omitempty"`
	PowNonce     uint64        `json:"pow_nonce,omitempty"`
	Timestamp    int64         `json:"timestamp,omitempty"`
	PubKey       string        `json:"pubkey,omitempty"`
	HWID         string        `json:"hwid,omitempty"`
	TargetPub    string        `json:"target_pub,omitempty"`
	Signature    string        `json:"signature,omitempty"`
	AvatarHash   string        `json:"avatar_hash,omitempty"`
	PropHash     string        `json:"prop_hash,omitempty"`
	ItemName     string        `json:"item_name,omitempty"`
	ItemType     string        `json:"item_type,omitempty"`
	TradeID      string        `json:"trade_id,omitempty"`
	Nick         string        `json:"nick,omitempty"`
	Pos          []float32     `json:"pos,omitempty"`
	Yaw          float32       `json:"yaw,omitempty"`
	Pitch        float32       `json:"pitch,omitempty"`
	Roll         float32       `json:"roll,omitempty"`
	Hash         string        `json:"hash,omitempty"`
	Seq          int           `json:"seq,omitempty"`
	Total        int           `json:"total,omitempty"`
	Data         string        `json:"data,omitempty"`
	Text         string        `json:"text,omitempty"`
	Channel      string        `json:"channel,omitempty"`
	PropID       string        `json:"prop_id,omitempty"`
	Scale        float32       `json:"scale,omitempty"`
	AnimClip     int           `json:"anim_clip,omitempty"`
	Portals      []WorldPortal `json:"portals,omitempty"`
	Code         string        `json:"code,omitempty"`
	Message      string        `json:"message,omitempty"`
}

type TransferWhisperPayload struct {
	Action     string        `json:"action"` // OFFER | ACCEPT | DECLINE
	TransferID string        `json:"transfer_id"`
	AssetKind  string        `json:"asset_kind"` // prop | avatar
	FileName   string        `json:"file_name"`
	Hash       string        `json:"hash"`
	License    *AssetLicense `json:"license,omitempty"`
}

const transferWhisperPrefix = "R87XFER:"

type OutgoingTransfer struct {
	TransferID string
	TargetPub  string
	AssetKind  string
	FilePath   string
	FileName   string
	Hash       string
	License    *AssetLicense
}

type IncomingTransfer struct {
	TransferID string
	FromPub    string
	FromNick   string
	AssetKind  string
	FileName   string
	Hash       string
	License    *AssetLicense
}

type PendingIncomingFile struct {
	FileName  string
	AssetKind string
	License   *AssetLicense
	FromPub   string
}

type RemotePeer struct {
	PubKey      string
	Nick        string
	Pos         rl.Vector3
	Yaw         float32
	TargetPos   rl.Vector3
	TargetYaw   float32
	HasPos      bool
	AvatarHash  string
	AnimClip    int
	AvatarScale float32
	LastSeen    time.Time
	Speaking    time.Time
}

type WorldProp struct {
	PropID   string
	Owner    string
	Hash     string
	Text     string
	Pos      rl.Vector3
	Yaw      float32
	Pitch    float32
	Roll     float32
	Scale    float32
	AnimClip int
}

type InventoryItem struct {
	Name      string
	Path      string
	Hash      string
	Kind      string
	SizeBytes int64
	Bounds    [3]float32
	HasBounds bool
	License   *AssetLicense
	StatusTag string
	CanSend   bool
	IsCreator bool
}

type PendingDrop struct {
	FileName string
	Hash     string
	Bytes    []byte
}

type AssetAssembler struct {
	Total     int
	Chunks    map[int][]byte
	CreatedAt time.Time
}

type AssemblyProgress struct {
	Hash     string
	Received int
	Total    int
}

type ChatEntry struct {
	Text      string
	Color     rl.Color
	Timestamp time.Time
}

type ModelAnimSet struct {
	Anims      []rl.ModelAnimation
	ClipIdx    int
	Frame      int32
	FrameFloat float64
	LastUpdate float64
}

type ModelMetrics struct {
	FeetOffsetY float32
	BaseScale   float32
}

type RayTarget struct {
	Kind      string // "prop" | "peer"
	ID        string
	PropHash  string
	Label     string
	SubLabel  string
	CanDelete bool
	Box       rl.BoundingBox
}

// --- Procedural Starter Avatars & Meshes ---

type starterMeshBuilder struct {
	pos, norm, col []float32
	idx            []uint16
	minV, maxV     [3]float32
}

func newStarterMeshBuilder() *starterMeshBuilder {
	return &starterMeshBuilder{
		minV: [3]float32{1e9, 1e9, 1e9},
		maxV: [3]float32{-1e9, -1e9, -1e9},
	}
}

func (mb *starterMeshBuilder) addQuad(p0, p1, p2, p3, n [3]float32, c [4]float32) {
	base := uint16(len(mb.pos) / 3)
	for _, p := range [4][3]float32{p0, p1, p2, p3} {
		mb.pos = append(mb.pos, p[0], p[1], p[2])
		mb.norm = append(mb.norm, n[0], n[1], n[2])
		mb.col = append(mb.col, c[0], c[1], c[2], c[3])
		for k := 0; k < 3; k++ {
			if p[k] < mb.minV[k] {
				mb.minV[k] = p[k]
			}
			if p[k] > mb.maxV[k] {
				mb.maxV[k] = p[k]
			}
		}
	}
	mb.idx = append(mb.idx, base, base+1, base+2, base, base+2, base+3)
}

func (mb *starterMeshBuilder) addBox(cx, cy, cz, sx, sy, sz float32, cTop, cSide [4]float32) {
	hx, hy, hz := sx*0.5, sy*0.5, sz*0.5
	x0, x1, y0, y1, z0, z1 := cx-hx, cx+hx, cy-hy, cy+hy, cz-hz, cz+hz
	mb.addQuad([3]float32{x0, y1, z1}, [3]float32{x1, y1, z1}, [3]float32{x1, y1, z0}, [3]float32{x0, y1, z0}, [3]float32{0, 1, 0}, cTop)
	mb.addQuad([3]float32{x0, y0, z0}, [3]float32{x1, y0, z0}, [3]float32{x1, y0, z1}, [3]float32{x0, y0, z1}, [3]float32{0, -1, 0}, cSide)
	mb.addQuad([3]float32{x0, y0, z1}, [3]float32{x1, y0, z1}, [3]float32{x1, y1, z1}, [3]float32{x0, y1, z1}, [3]float32{0, 0, 1}, cSide)
	mb.addQuad([3]float32{x1, y0, z0}, [3]float32{x0, y0, z0}, [3]float32{x0, y1, z0}, [3]float32{x1, y1, z0}, [3]float32{0, 0, -1}, cSide)
	mb.addQuad([3]float32{x1, y0, z1}, [3]float32{x1, y0, z0}, [3]float32{x1, y1, z0}, [3]float32{x1, y1, z1}, [3]float32{1, 0, 0}, cSide)
	mb.addQuad([3]float32{x0, y0, z0}, [3]float32{x0, y0, z1}, [3]float32{x0, y1, z1}, [3]float32{x0, y1, z0}, [3]float32{-1, 0, 0}, cSide)
}

func (mb *starterMeshBuilder) encodeGLB() []byte {
	vCount := len(mb.pos) / 3
	pBytes := make([]byte, len(mb.pos)*4)
	for i, v := range mb.pos {
		binary.LittleEndian.PutUint32(pBytes[i*4:], math.Float32bits(v))
	}
	nBytes := make([]byte, len(mb.norm)*4)
	for i, v := range mb.norm {
		binary.LittleEndian.PutUint32(nBytes[i*4:], math.Float32bits(v))
	}
	cBytes := make([]byte, len(mb.col)*4)
	for i, v := range mb.col {
		binary.LittleEndian.PutUint32(cBytes[i*4:], math.Float32bits(v))
	}
	iBytes := make([]byte, len(mb.idx)*2)
	for i, id := range mb.idx {
		binary.LittleEndian.PutUint16(iBytes[i*2:], id)
	}
	for len(iBytes)%4 != 0 {
		iBytes = append(iBytes, 0, 0)
	}
	var binBuf []byte
	pOff := 0
	binBuf = append(binBuf, pBytes...)
	nOff := len(binBuf)
	binBuf = append(binBuf, nBytes...)
	cOff := len(binBuf)
	binBuf = append(binBuf, cBytes...)
	iOff := len(binBuf)
	binBuf = append(binBuf, iBytes...)

	gltf := map[string]any{
		"asset":  map[string]string{"version": "2.0"},
		"scene":  0,
		"scenes": []any{map[string]any{"nodes": []int{0}}},
		"nodes":  []any{map[string]int{"mesh": 0}},
		"meshes": []any{map[string]any{"primitives": []any{map[string]any{
			"attributes": map[string]int{"POSITION": 0, "NORMAL": 1, "COLOR_0": 2},
			"indices":    3,
		}}}},
		"buffers": []any{map[string]int{"byteLength": len(binBuf)}},
		"bufferViews": []any{
			map[string]int{"buffer": 0, "byteOffset": pOff, "byteLength": len(pBytes), "target": 34962},
			map[string]int{"buffer": 0, "byteOffset": nOff, "byteLength": len(nBytes), "target": 34962},
			map[string]int{"buffer": 0, "byteOffset": cOff, "byteLength": len(cBytes), "target": 34962},
			map[string]int{"buffer": 0, "byteOffset": iOff, "byteLength": len(mb.idx) * 2, "target": 34963},
		},
		"accessors": []any{
			map[string]any{"bufferView": 0, "componentType": 5126, "count": vCount, "type": "VEC3", "min": []float32{mb.minV[0], mb.minV[1], mb.minV[2]}, "max": []float32{mb.maxV[0], mb.maxV[1], mb.maxV[2]}},
			map[string]any{"bufferView": 1, "componentType": 5126, "count": vCount, "type": "VEC3"},
			map[string]any{"bufferView": 2, "componentType": 5126, "count": vCount, "type": "VEC4"},
			map[string]any{"bufferView": 3, "componentType": 5123, "count": len(mb.idx), "type": "SCALAR"},
		},
	}
	jBytes, _ := json.Marshal(gltf)
	for len(jBytes)%4 != 0 {
		jBytes = append(jBytes, ' ')
	}
	totalLen := uint32(12 + 8 + len(jBytes) + 8 + len(binBuf))
	out := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(out[0:4], 0x46546C67)
	binary.LittleEndian.PutUint32(out[4:8], 2)
	binary.LittleEndian.PutUint32(out[8:12], totalLen)
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(jBytes)))
	binary.LittleEndian.PutUint32(out[16:20], 0x4E4F534A)
	copy(out[20:20+len(jBytes)], jBytes)
	bOff := 20 + len(jBytes)
	binary.LittleEndian.PutUint32(out[bOff:bOff+4], uint32(len(binBuf)))
	binary.LittleEndian.PutUint32(out[bOff+4:bOff+8], 0x004E4942)
	copy(out[bOff+8:], binBuf)
	return out
}

func buildStarterAvatarGLB(style string) []byte {
	mb := newStarterMeshBuilder()
	var primary, second, accent, dark [4]float32
	switch style {
	case "nomad":
		primary = [4]float32{0.25, 0.20, 0.14, 1.0}
		second = [4]float32{0.36, 0.29, 0.20, 1.0}
		accent = [4]float32{0.96, 0.72, 0.18, 1.0}
		dark = [4]float32{0.11, 0.09, 0.07, 1.0}
	case "oracle":
		primary = [4]float32{0.24, 0.13, 0.17, 1.0}
		second = [4]float32{0.34, 0.18, 0.24, 1.0}
		accent = [4]float32{0.96, 0.26, 0.42, 1.0}
		dark = [4]float32{0.11, 0.06, 0.08, 1.0}
	default:
		primary = [4]float32{0.14, 0.20, 0.29, 1.0}
		second = [4]float32{0.22, 0.29, 0.40, 1.0}
		accent = [4]float32{0.15, 0.86, 0.96, 1.0}
		dark = [4]float32{0.07, 0.10, 0.15, 1.0}
	}
	mb.addBox(-0.12, 0.07, 0.03, 0.14, 0.14, 0.19, second, dark)
	mb.addBox(0.12, 0.07, 0.03, 0.14, 0.14, 0.19, second, dark)
	mb.addBox(-0.12, 0.46, 0, 0.12, 0.64, 0.12, primary, dark)
	mb.addBox(0.12, 0.46, 0, 0.12, 0.64, 0.12, primary, dark)
	mb.addBox(0, 0.84, 0, 0.42, 0.14, 0.24, dark, dark)
	mb.addBox(0, 1.12, 0, 0.46, 0.44, 0.26, primary, second)
	mb.addBox(0, 1.15, 0.145, 0.20, 0.18, 0.03, accent, accent)
	mb.addBox(0, 1.14, -0.18, 0.26, 0.30, 0.12, second, dark)
	mb.addBox(-0.31, 1.26, 0, 0.18, 0.16, 0.18, second, accent)
	mb.addBox(0.31, 1.26, 0, 0.18, 0.16, 0.18, second, accent)
	mb.addBox(-0.31, 0.98, 0, 0.11, 0.42, 0.11, primary, dark)
	mb.addBox(0.31, 0.98, 0, 0.11, 0.42, 0.11, primary, dark)
	mb.addBox(0, 1.37, 0, 0.14, 0.08, 0.14, dark, dark)
	mb.addBox(0, 1.54, 0, 0.30, 0.28, 0.30, primary, second)
	mb.addBox(0, 1.55, 0.16, 0.26, 0.08, 0.03, accent, accent)
	return mb.encodeGLB()
}

func buildBoxGLB(w, h, d float32) []byte {
	mb := newStarterMeshBuilder()
	mb.addBox(0, h*0.5, 0, w, h, d, [4]float32{0.20, 0.28, 0.39, 1.0}, [4]float32{0.12, 0.17, 0.25, 1.0})
	return mb.encodeGLB()
}

// --- Modern Fonts, Glass Panels & UI Helpers ---

var (
	uiFont    rl.Font
	hasUIFont bool
)

func loadBestUIFont(baseDir string) (rl.Font, bool) {
	candidates := []string{
		filepath.Join(baseDir, "font.ttf"),
		filepath.Join(baseDir, "font.otf"),
		"/usr/share/fonts/TTF/Inter-Regular.ttf",
		"/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf",
		"/usr/share/fonts/TTF/DejaVuSans.ttf",
		"/usr/share/fonts/TTF/LiberationSans-Regular.ttf",
		"/usr/share/fonts/noto/NotoSans-Regular.ttf",
		"/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf",
		"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
		"/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
		"/usr/local/share/fonts/dejavu/DejaVuSans.ttf",
		"/usr/local/share/fonts/Liberation/LiberationSans-Regular.ttf",
		"/usr/X11R6/lib/X11/fonts/TTF/DejaVuSans.ttf",
		"C:\\Windows\\Fonts\\segoeui.ttf",
		"C:\\Windows\\Fonts\\consola.ttf",
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			f := rl.LoadFontEx(p, 36, nil, 512)
			if f.BaseSize > 0 && f.Texture.ID > 0 {
				rl.SetTextureFilter(f.Texture, rl.FilterBilinear)
				return f, true
			}
		}
	}
	return rl.GetFontDefault(), false
}

func uiTextWidth(text string, fontSize int32) int32 {
	safe := sanitizeText(text, 0)
	if hasUIFont {
		sz := rl.MeasureTextEx(uiFont, safe, float32(fontSize), 1.0)
		return int32(math.Ceil(float64(sz.X)))
	}
	return rl.MeasureText(safe, fontSize)
}

func drawUIText(text string, x, y, fontSize int32, col rl.Color) {
	safe := sanitizeText(text, 0)
	if hasUIFont {
		rl.DrawTextEx(uiFont, safe, rl.NewVector2(float32(x), float32(y)), float32(fontSize), 1.0, col)
		return
	}
	rl.DrawText(safe, x, y, fontSize, col)
}

func drawUITextShadow(text string, x, y, fontSize int32, col rl.Color) {
	drawUIText(text, x+1, y+1, fontSize, rl.NewColor(3, 5, 10, 215))
	drawUIText(text, x, y, fontSize, col)
}

func drawGlassPanel(x, y, w, h int32, accent rl.Color, bgAlpha uint8) {
	shadowRec := rl.NewRectangle(float32(x+4), float32(y+6), float32(w), float32(h))
	rl.DrawRectangleRounded(shadowRec, 0.04, 12, rl.NewColor(2, 4, 9, 145))

	rec := rl.NewRectangle(float32(x), float32(y), float32(w), float32(h))
	bgR := uint8(10 + int(accent.R)/18)
	bgG := uint8(13 + int(accent.G)/18)
	bgB := uint8(20 + int(accent.B)/18)
	rl.DrawRectangleRounded(rec, 0.04, 12, rl.NewColor(bgR, bgG, bgB, bgAlpha))
	borderCol := rl.NewColor(
		uint8(clampFloat32(float32(accent.R)*0.65, 45, 255)),
		uint8(clampFloat32(float32(accent.G)*0.65, 45, 255)),
		uint8(clampFloat32(float32(accent.B)*0.65, 45, 255)),
		230,
	)
	rl.DrawRectangleRoundedLinesEx(rec, 0.04, 12, 1.6, borderCol)
	rl.DrawRectangle(x+14, y+1, w-28, 3, accent)
}

func drawModalBackdrop(sw, sh int32) {
	rl.DrawRectangle(0, 0, sw, sh, rl.NewColor(4, 6, 12, 160))
}

func drawKeyBadge(text string, x, y, fontSize int32, fg, bg, border rl.Color) int32 {
	tw := uiTextWidth(text, fontSize)
	bw := tw + 16
	bh := fontSize + 8
	rec := rl.NewRectangle(float32(x), float32(y), float32(bw), float32(bh))
	rl.DrawRectangleRounded(rec, 0.32, 8, bg)
	rl.DrawRectangleRoundedLinesEx(rec, 0.32, 8, 1.15, border)
	drawUIText(text, x+8, y+4, fontSize, fg)
	return bw
}

func truncateToWidth(text string, fontSize, maxWidth int32) string {
	if text == "" || maxWidth <= 24 || uiTextWidth(text, fontSize) <= maxWidth {
		return text
	}
	runes := []rune(text)
	for i := len(runes) - 1; i >= 1; i-- {
		cand := string(runes[:i]) + "..."
		if uiTextWidth(cand, fontSize) <= maxWidth {
			return cand
		}
	}
	return "..."
}

func fitInputTail(prefix, input, suffix string, fontSize, maxWidth int32) string {
	full := prefix + input + suffix
	if maxWidth <= 40 || uiTextWidth(full, fontSize) <= maxWidth {
		return full
	}
	runes := []rune(input)
	for i := 1; i <= len(runes); i++ {
		cand := prefix + "..." + string(runes[i:]) + suffix
		if uiTextWidth(cand, fontSize) <= maxWidth {
			return cand
		}
	}
	return prefix + suffix
}

func wrapChatLine(text string, fontSize, maxWidth int32) []string {
	if text == "" {
		return nil
	}
	if maxWidth <= 40 || uiTextWidth(text, fontSize) <= maxWidth {
		return []string{text}
	}
	var out []string
	cur := ""
	for _, w := range strings.Fields(text) {
		cand := w
		if cur != "" {
			cand = cur + " " + w
		}
		if uiTextWidth(cand, fontSize) <= maxWidth {
			cur = cand
			continue
		}
		if cur != "" {
			out = append(out, cur)
			cur = ""
		}
		if uiTextWidth(w, fontSize) > maxWidth {
			var chunk strings.Builder
			for _, r := range w {
				test := chunk.String() + string(r)
				if uiTextWidth(test, fontSize) > maxWidth && chunk.Len() > 0 {
					out = append(out, chunk.String())
					chunk.Reset()
				}
				chunk.WriteRune(r)
			}
			cur = chunk.String()
		} else {
			cur = w
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// --- GLSL 330 Distance Fog & Rim Lighting Shader ---

func buildFogShader() (rl.Shader, int32, int32, int32) {
	vs := `#version 330
in vec3 vertexPosition;
in vec2 vertexTexCoord;
in vec3 vertexNormal;
in vec4 vertexColor;
uniform mat4 mvp;
uniform mat4 matModel;
out vec2 fragTexCoord;
out vec4 fragColor;
out vec3 fragWorldPos;
out vec3 fragNormal;
void main() {
    fragTexCoord = vertexTexCoord;
    fragColor = vertexColor;
    vec4 wp = matModel * vec4(vertexPosition, 1.0);
    fragWorldPos = wp.xyz;
    fragNormal = normalize(mat3(matModel) * vertexNormal);
    gl_Position = mvp * vec4(vertexPosition, 1.0);
}
`
	fs := `#version 330
in vec2 fragTexCoord;
in vec4 fragColor;
in vec3 fragWorldPos;
in vec3 fragNormal;
uniform sampler2D texture0;
uniform vec4 colDiffuse;
uniform vec3 viewPos;
uniform vec3 viewDir;
uniform vec4 fogColor;
uniform float horrorLevel;
out vec4 finalColor;
void main() {
    vec4 texel = texture(texture0, fragTexCoord);
    vec4 base = texel * colDiffuse * fragColor;
    if (base.a < 0.05) discard;
    vec3 n = normalize(fragNormal);
    if (length(fragNormal) < 0.01) n = vec3(0.0, 1.0, 0.0);
    float hemi = dot(n, vec3(0.0, 1.0, 0.0)) * 0.5 + 0.5;
    float key = max(dot(n, normalize(vec3(0.45, 0.85, 0.35))), 0.0);
    vec3 lit = base.rgb * (0.60 + 0.24 * hemi + 0.28 * key);
    float dist = length(fragWorldPos - viewPos);
    float fogFactor = clamp((dist - 18.0) / 85.0, 0.0, 0.88);
    vec3 outRGB = mix(lit, fogColor.rgb, fogFactor);
    if (horrorLevel > 0.01) {
        vec3 toFrag = normalize(fragWorldPos - viewPos);
        float spot = smoothstep(0.82, 0.96, dot(toFrag, normalize(viewDir)));
        float beam = spot * clamp(1.0 - dist / 22.0, 0.0, 1.0) * horrorLevel;
        vec3 darkBase = base.rgb * (0.07 + 0.05 * hemi) * vec3(1.15, 0.72, 0.72);
        vec3 flashLit = base.rgb * (0.95 + 0.35 * key) * vec3(1.05, 0.96, 0.85) * beam;
        float hFog = clamp((dist - 2.5) / 18.5, 0.0, 0.97);
        vec3 hFogCol = vec3(0.045, 0.008, 0.012);
        outRGB = mix(darkBase + flashLit, hFogCol, hFog);
    }
    finalColor = vec4(outRGB, base.a);
}
`
	sh := rl.LoadShaderFromMemory(vs, fs)
	viewPosLoc := rl.GetShaderLocation(sh, "viewPos")
	viewDirLoc := rl.GetShaderLocation(sh, "viewDir")
	fogColorLoc := rl.GetShaderLocation(sh, "fogColor")
	horrorLoc := rl.GetShaderLocation(sh, "horrorLevel")
	if fogColorLoc >= 0 {
		rl.SetShaderValue(sh, fogColorLoc, []float32{10.0 / 255.0, 14.0 / 255.0, 22.0 / 255.0, 1.0}, rl.ShaderUniformVec4)
	}
	return sh, viewPosLoc, viewDirLoc, horrorLoc
}

// --- Model Animation, Metrics & Drawing ---

func glbHasAnimations(glbPath string) bool {
	b, err := os.ReadFile(glbPath)
	if err != nil || len(b) < 20 || binary.LittleEndian.Uint32(b[0:4]) != 0x46546C67 {
		return false
	}
	jsonLen := int(binary.LittleEndian.Uint32(b[12:16]))
	if binary.LittleEndian.Uint32(b[16:20]) != 0x4E4F534A || jsonLen <= 0 || 20+jsonLen > len(b) {
		return false
	}
	var doc struct {
		Animations []json.RawMessage `json:"animations"`
	}
	return json.Unmarshal(b[20:20+jsonLen], &doc) == nil && len(doc.Animations) > 0
}

func modelTotalVerts(m rl.Model) int {
	if m.MeshCount <= 0 || m.Meshes == nil {
		return 0
	}
	meshes := unsafe.Slice(m.Meshes, m.MeshCount)
	total := 0
	for i := range meshes {
		total += int(meshes[i].VertexCount)
	}
	return total
}

func loadModelWithAnims(glbPath string, sh rl.Shader, useFog bool) (rl.Model, *ModelAnimSet) {
	if raw, err := os.ReadFile(glbPath); err != nil || validateGLB(raw, MaxDefaultEnvBytes) != nil {
		log.Printf("[GLB WARN] pre-flight check failed for %s: %v", filepath.Base(glbPath), err)
		return rl.Model{}, nil
	}
	var m rl.Model
	func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[GLB ERR] panic loading %s: %v", filepath.Base(glbPath), r)
			}
		}()
		m = rl.LoadModel(glbPath)
	}()
	if m.MeshCount <= 0 {
		log.Printf("[GLB WARN] model has 0 meshes: %s", filepath.Base(glbPath))
		return m, nil
	}
	if useFog && sh.ID > 0 && m.MaterialCount > 0 && m.Materials != nil {
		mats := unsafe.Slice(m.Materials, m.MaterialCount)
		for i := range mats {
			mats[i].Shader = sh
		}
	}
	if glbHasAnimations(glbPath) && modelTotalVerts(m) <= 80000 {
		var anims []rl.ModelAnimation
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[GLB ANIM ERR] panic loading anims for %s: %v", filepath.Base(glbPath), r)
				}
			}()
			anims = rl.LoadModelAnimations(glbPath)
		}()
		if len(anims) > 0 {
			return m, &ModelAnimSet{Anims: anims, Frame: 0, LastUpdate: rl.GetTime()}
		}
	}
	return m, nil
}

func poseModelAnimClip(m rl.Model, animSet *ModelAnimSet, clipIdx int, phaseOffset int32) {
	if animSet == nil || len(animSet.Anims) == 0 || m.MeshCount <= 0 {
		return
	}
	if clipIdx < 0 {
		if animSet.Anims[0].KeyframeCount > 0 {
			rl.UpdateModelAnimation(m, animSet.Anims[0], 0)
		}
		return
	}
	if clipIdx >= len(animSet.Anims) {
		clipIdx = len(animSet.Anims) - 1
	}
	anim := animSet.Anims[clipIdx]
	if anim.KeyframeCount <= 0 {
		return
	}
	baseFrame := animSet.Frame
	if animSet.FrameFloat > 0 {
		baseFrame = int32(math.Floor(animSet.FrameFloat))
	}
	frame := (baseFrame + phaseOffset) % anim.KeyframeCount
	if frame < 0 {
		frame += anim.KeyframeCount
	}
	rl.UpdateModelAnimation(m, anim, float32(frame))
}

func computeModelMetrics(m rl.Model) ModelMetrics {
	met := ModelMetrics{BaseScale: 1.0}
	if m.MeshCount <= 0 {
		return met
	}
	bb := rl.GetModelBoundingBox(m)
	if !math.IsNaN(float64(bb.Min.Y)) && !math.IsInf(float64(bb.Min.Y), 0) {
		met.FeetOffsetY = -bb.Min.Y
	}
	extY := bb.Max.Y - bb.Min.Y
	extX := bb.Max.X - bb.Min.X
	extZ := bb.Max.Z - bb.Min.Z
	refDim := extY
	if extX > refDim*1.6 {
		refDim = extX * 0.75
	}
	if extZ > refDim*1.6 {
		refDim = extZ * 0.75
	}
	if refDim > 2.4 || (refDim > 0.001 && refDim < 0.45) {
		met.BaseScale = 1.75 / refDim
	}
	return met
}

func drawModelEuler(m rl.Model, pos rl.Vector3, yawDeg, pitchDeg, rollDeg, scale float32, tint rl.Color) {
	if scale <= 0 {
		scale = 1.0
	}
	if math.Abs(float64(pitchDeg)) < 0.01 && math.Abs(float64(rollDeg)) < 0.01 {
		rl.DrawModelEx(m, pos, rl.NewVector3(0, 1, 0), yawDeg, rl.NewVector3(scale, scale, scale), tint)
		return
	}
	const deg2rad = float32(math.Pi / 180.0)
	orig := m.Transform
	rot := rl.MatrixRotateXYZ(rl.NewVector3(pitchDeg*deg2rad, yawDeg*deg2rad, rollDeg*deg2rad))
	m.Transform = rl.MatrixMultiply(orig, rot)
	rl.DrawModelEx(m, pos, rl.NewVector3(0, 1, 0), 0, rl.NewVector3(scale, scale, scale), tint)
	m.Transform = orig
}

func reloadInventoryModels(inv []InventoryItem, cacheDir string, models map[string]rl.Model, anims map[string]*ModelAnimSet, metrics map[string]ModelMetrics, fogShader rl.Shader, enableFog bool) {
	for _, it := range inv {
		if oldM, ok := models[it.Hash]; ok {
			if oldA, hasA := anims[it.Hash]; hasA && len(oldA.Anims) > 0 {
				rl.UnloadModelAnimations(oldA.Anims)
				delete(anims, it.Hash)
			}
			rl.UnloadModel(oldM)
		}
		m, a := loadModelWithAnims(filepath.Join(cacheDir, it.Hash+".glb"), fogShader, enableFog)
		if enableFog && fogShader.ID > 0 && m.MeshCount > 0 && m.MaterialCount > 0 && m.Materials != nil {
			mats := unsafe.Slice(m.Materials, m.MaterialCount)
			for i := range mats {
				mats[i].Shader = fogShader
			}
		}
		models[it.Hash] = m
		if a != nil {
			anims[it.Hash] = a
		}
		delete(metrics, it.Hash)
	}
}

func populateInventoryBounds(items []InventoryItem, models map[string]rl.Model) {
	for i := range items {
		if items[i].HasBounds {
			continue
		}
		if m, ok := models[items[i].Hash]; ok && m.MeshCount > 0 {
			bb := rl.GetModelBoundingBox(m)
			items[i].Bounds = [3]float32{bb.Max.X - bb.Min.X, bb.Max.Y - bb.Min.Y, bb.Max.Z - bb.Min.Z}
			items[i].HasBounds = true
		}
	}
}

// --- OS File Picker, Folder Opener & Clipboard ---

func pickLocalGLBFileDialog(title string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	switch runtime.GOOS {
	case "windows":
		ps := `Add-Type -AssemblyName System.Windows.Forms; $f = New-Object System.Windows.Forms.OpenFileDialog; $f.Filter = 'glTF Binary (*.glb)|*.glb'; $f.Title = '` + strings.ReplaceAll(title, "'", "") + `'; if ($f.ShowDialog() -eq 'OK') { $f.FileName }`
		if out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-STA", "-Command", ps).Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	case "darwin":
		sc := `POSIX path of (choose file with prompt "` + strings.ReplaceAll(title, `"`, `'`) + `" of type {"glb"})`
		if out, err := exec.CommandContext(ctx, "osascript", "-e", sc).Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	default:
		for _, tool := range [][]string{
			{"zenity", "--file-selection", "--title=" + title, "--file-filter=glTF Binary (*.glb) | *.glb *.GLB"},
			{"kdialog", "--getopenfilename", ".", "*.glb|glTF Binary (*.glb)"},
			{"yad", "--file", "--title=" + title, "--file-filter=*.glb"},
		} {
			if _, err := exec.LookPath(tool[0]); err == nil {
				if out, err := exec.CommandContext(ctx, tool[0], tool[1:]...).Output(); err == nil {
					return strings.TrimSpace(string(out))
				}
			}
		}
	}
	return ""
}

func openLocalFolderOS(dir string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer", dir)
	case "darwin":
		cmd = exec.Command("open", dir)
	default:
		if _, err := exec.LookPath("xdg-open"); err == nil {
			cmd = exec.Command("xdg-open", dir)
		}
	}
	if cmd != nil && cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

func runClipboardWriteCmd(text string, name string, args ...string) bool {
	bin, err := exec.LookPath(name)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(text)
	// Detach stdout/stderr so background clipboard owners (xclip/xsel/wl-copy) do not hang CombinedOutput
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		return false
	}
	return true
}

func setClipboardSafe(text string) bool {
	if text == "" {
		return false
	}
	rl.SetClipboardText(text)
	ok := (rl.GetClipboardText() == text)

	switch runtime.GOOS {
	case "windows":
		if runClipboardWriteCmd(text, "clip") {
			ok = true
		}
	case "darwin":
		if runClipboardWriteCmd(text, "pbcopy") {
			ok = true
		}
	default:
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			if runClipboardWriteCmd(text, "wl-copy") {
				ok = true
			}
		}
		if os.Getenv("DISPLAY") != "" {
			if runClipboardWriteCmd(text, "xclip", "-selection", "clipboard") {
				_ = runClipboardWriteCmd(text, "xclip", "-selection", "primary")
				ok = true
			} else if runClipboardWriteCmd(text, "xsel", "--clipboard", "--input") {
				_ = runClipboardWriteCmd(text, "xsel", "--primary", "--input")
				ok = true
			}
		}
	}
	return ok
}

func getClipboardSafe() string {
	switch runtime.GOOS {
	case "windows":
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "Get-Clipboard").Output(); err == nil && len(out) > 0 {
			return strings.TrimRight(string(out), "\r\n")
		}
	case "darwin":
		if bin, err := exec.LookPath("pbpaste"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			if out, err := exec.CommandContext(ctx, bin).Output(); err == nil && len(out) > 0 {
				return string(out)
			}
		}
	default:
		var tools [][]string
		if os.Getenv("WAYLAND_DISPLAY") != "" {
			tools = append(tools, []string{"wl-paste", "-n"})
		}
		if os.Getenv("DISPLAY") != "" {
			tools = append(tools,
				[]string{"xclip", "-selection", "clipboard", "-o"},
				[]string{"xsel", "--clipboard", "--output"},
			)
		}
		for _, args := range tools {
			if bin, err := exec.LookPath(args[0]); err == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
				out, err := exec.CommandContext(ctx, bin, args[1:]...).Output()
				cancel()
				if err == nil && len(out) > 0 {
					return string(out)
				}
			}
		}
	}
	return rl.GetClipboardText()
}

// --- Ambient Radio, Networking & Transfers ---

// --- Procedural Spatial & UI Sound Effects (WAV Synth) ---

type SFXBank struct {
	ready       bool
	stepSound   rl.Sound
	jumpSnd     rl.Sound
	placeSound  rl.Sound
	interactSnd rl.Sound
	tradeSound  rl.Sound
	stackSound  rl.Sound
	beaconSound rl.Sound
	portalSound rl.Sound
	horrorSting rl.Sound
	glitchSnd   rl.Sound
	keyClick    rl.Sound
	equipSnd    rl.Sound
	errorSnd    rl.Sound
}

func buildProceduralWAV(sampleRate int, durationSec float64, gen func(t, normT float64) float64) []byte {
	numSamples := int(float64(sampleRate) * durationSec)
	if numSamples < 1 {
		numSamples = 1
	}
	dataSize := numSamples * 2
	out := make([]byte, 44+dataSize)
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(36+dataSize))
	copy(out[8:12], "WAVE")
	copy(out[12:16], "fmt ")
	binary.LittleEndian.PutUint32(out[16:20], 16)
	binary.LittleEndian.PutUint16(out[20:22], 1)
	binary.LittleEndian.PutUint16(out[22:24], 1)
	binary.LittleEndian.PutUint32(out[24:28], uint32(sampleRate))
	binary.LittleEndian.PutUint32(out[28:32], uint32(sampleRate*2))
	binary.LittleEndian.PutUint16(out[32:34], 2)
	binary.LittleEndian.PutUint16(out[34:36], 16)
	copy(out[36:40], "data")
	binary.LittleEndian.PutUint32(out[40:44], uint32(dataSize))
	for i := 0; i < numSamples; i++ {
		t := float64(i) / float64(sampleRate)
		normT := float64(i) / float64(numSamples)
		v := gen(t, normT)
		if v > 1.0 {
			v = 1.0
		} else if v < -1.0 {
			v = -1.0
		}
		binary.LittleEndian.PutUint16(out[44+i*2:], uint16(int16(v*32767.0)))
	}
	return out
}

func loadSynthWAVSound(wavBytes []byte) rl.Sound {
	w := rl.LoadWaveFromMemory(".wav", wavBytes, int32(len(wavBytes)))
	if w.FrameCount == 0 {
		return rl.Sound{}
	}
	snd := rl.LoadSoundFromWave(w)
	rl.UnloadWave(w)
	return snd
}

// worldSoundBank plays sound files that world.lua asks for. Files come from the
// world folder over HTTP; downloads happen off the main thread and results are
// handed back through a channel, because Raylib audio calls must stay on it.
type worldSoundBank struct {
	loaded  map[string]rl.Sound // key: server|file
	pending map[string]float32  // downloads in flight -> volume to play at
	failed  map[string]bool
	results chan worldSoundResult
}

type worldSoundResult struct {
	key  string
	ext  string
	data []byte
}

const (
	worldSoundMaxBytes = 2 << 20
	worldSoundMaxFiles = 32
)

func newWorldSoundBank() *worldSoundBank {
	return &worldSoundBank{
		loaded: make(map[string]rl.Sound), pending: make(map[string]float32),
		failed: make(map[string]bool), results: make(chan worldSoundResult, 16),
	}
}

func (b *worldSoundBank) Play(server, file string, vol float32) {
	if b == nil || vol <= 0.01 || !rl.IsAudioDeviceReady() {
		return
	}
	addr := normalizeServerAddr(server)
	name, ok := cleanWorldSoundName(file)
	if addr == "" || !ok {
		return
	}
	key := addr + "|" + name
	if snd, ok := b.loaded[key]; ok {
		rl.SetSoundVolume(snd, clampFloat32(vol, 0, 1))
		rl.PlaySound(snd)
		return
	}
	if _, busy := b.pending[key]; busy || b.failed[key] || len(b.loaded)+len(b.pending) >= worldSoundMaxFiles {
		return
	}
	b.pending[key] = vol
	go func() {
		res := worldSoundResult{key: key, ext: strings.ToLower(filepath.Ext(name))}
		if resp, err := fastHTTPClient.Get("http://" + addr + "/" + name); err == nil {
			if resp.StatusCode == http.StatusOK {
				if body, err := io.ReadAll(io.LimitReader(resp.Body, worldSoundMaxBytes+1)); err == nil && len(body) <= worldSoundMaxBytes {
					res.data = body
				}
			}
			_ = resp.Body.Close()
		}
		b.results <- res
	}()
}

// Pump finishes downloads on the main thread. Call once per frame.
func (b *worldSoundBank) Pump() {
	if b == nil {
		return
	}
	for {
		select {
		case res := <-b.results:
			vol := b.pending[res.key]
			delete(b.pending, res.key)
			if len(res.data) == 0 {
				b.failed[res.key] = true
				continue
			}
			w := rl.LoadWaveFromMemory(res.ext, res.data, int32(len(res.data)))
			if w.FrameCount == 0 {
				b.failed[res.key] = true
				continue
			}
			snd := rl.LoadSoundFromWave(w)
			rl.UnloadWave(w)
			b.loaded[res.key] = snd
			rl.SetSoundVolume(snd, clampFloat32(vol, 0, 1))
			rl.PlaySound(snd)
		default:
			return
		}
	}
}

func newSFXBank() *SFXBank {
	const sr = 22050
	bank := &SFXBank{ready: true}
	bank.stepSound = loadSynthWAVSound(buildProceduralWAV(sr, 0.08, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 2.5)
		return env * 0.22 * math.Sin(2*math.Pi*(115.0-55.0*nt)*t)
	}))
	bank.placeSound = loadSynthWAVSound(buildProceduralWAV(sr, 0.14, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.8)
		return env * 0.32 * (math.Sin(2*math.Pi*320.0*t) + 0.5*math.Sin(2*math.Pi*640.0*t))
	}))
	bank.interactSnd = loadSynthWAVSound(buildProceduralWAV(sr, 0.16, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.6)
		freq := 520.0
		if nt > 0.45 {
			freq = 780.0
		}
		return env * 0.28 * math.Sin(2*math.Pi*freq*t)
	}))
	bank.stackSound = loadSynthWAVSound(buildProceduralWAV(sr, 0.12, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 2.0)
		return env * 0.25 * math.Sin(2*math.Pi*(260.0+180.0*nt)*t)
	}))
	bank.beaconSound = loadSynthWAVSound(buildProceduralWAV(sr, 0.22, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.5)
		freq := 880.0
		if nt > 0.5 {
			freq = 1174.66
		}
		return env * 0.20 * math.Sin(2*math.Pi*freq*t)
	}))
	bank.tradeSound = loadSynthWAVSound(buildProceduralWAV(sr, 0.34, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.4)
		f := 587.33
		if nt > 0.5 {
			f = 880.0
		}
		return env * 0.30 * math.Sin(2*math.Pi*f*t)
	}))
	bank.portalSound = loadSynthWAVSound(buildProceduralWAV(sr, 0.45, func(t, nt float64) float64 {
		env := math.Sin(math.Pi * nt)
		return env * 0.30 * math.Sin(2*math.Pi*(180.0+420.0*nt)*t)
	}))
	bank.horrorSting = loadSynthWAVSound(buildProceduralWAV(sr, 0.85, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.2)
		drone := math.Sin(2*math.Pi*55.0*t) + 0.8*math.Sin(2*math.Pi*58.5*t) + 0.4*math.Sin(2*math.Pi*116.5*t)
		return env * 0.26 * drone
	}))
	bank.glitchSnd = loadSynthWAVSound(buildProceduralWAV(sr, 0.55, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.1)
		bit := math.Sin(2 * math.Pi * (220.0 + 900.0*math.Mod(t*19.0, 1.0)) * t)
		return env * 0.34 * bit
	}))
	bank.jumpSnd = loadSynthWAVSound(buildProceduralWAV(sr, 0.14, func(t, nt float64) float64 {
		env := math.Sin(math.Pi * nt)
		return env * 0.24 * math.Sin(2*math.Pi*(160.0+320.0*nt)*t)
	}))
	bank.keyClick = loadSynthWAVSound(buildProceduralWAV(sr, 0.035, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 3.0)
		return env * 0.16 * math.Sin(2*math.Pi*940.0*t)
	}))
	bank.equipSnd = loadSynthWAVSound(buildProceduralWAV(sr, 0.18, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.7)
		f := 440.0
		if nt > 0.4 {
			f = 659.25
		}
		return env * 0.26 * math.Sin(2*math.Pi*f*t)
	}))
	bank.errorSnd = loadSynthWAVSound(buildProceduralWAV(sr, 0.22, func(t, nt float64) float64 {
		env := math.Pow(1.0-nt, 1.5)
		f := 190.0
		if nt > 0.5 {
			f = 145.0
		}
		return env * 0.28 * math.Sin(2*math.Pi*f*t)
	}))
	return bank
}

func (b *SFXBank) Play(snd rl.Sound, vol float32) {
	if b == nil || !b.ready || snd.FrameCount == 0 || vol <= 0.01 {
		return
	}
	rl.SetSoundVolume(snd, clampFloat32(vol, 0, 1.0))
	rl.PlaySound(snd)
}

func (b *SFXBank) Close() {
	if b == nil || !b.ready {
		return
	}
	b.ready = false
	for _, s := range []rl.Sound{b.stepSound, b.jumpSnd, b.placeSound, b.stackSound, b.beaconSound, b.interactSnd, b.tradeSound, b.portalSound, b.horrorSting, b.glitchSnd, b.keyClick, b.equipSnd, b.errorSnd} {
		if s.FrameCount > 0 {
			rl.UnloadSound(s)
		}
	}
}

type AmbientRadioPlayer struct {
	mu    sync.Mutex
	cmd   *exec.Cmd
	url   string
	muted bool
	vol   float32
}

func (a *AmbientRadioPlayer) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cmd != nil && a.cmd.Process != nil {
		_ = a.cmd.Process.Kill()
		_ = a.cmd.Wait()
	}
	a.cmd, a.url = nil, ""
}

func (a *AmbientRadioPlayer) Start(streamURL string, vol float32) bool {
	a.Stop()
	clean := strings.TrimSpace(streamURL)
	u, err := url.Parse(clean)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	a.mu.Lock()
	a.vol, a.url = vol, clean
	if a.muted || vol <= 0.01 {
		a.mu.Unlock()
		return true
	}
	pct := int(clampFloat32(vol*100, 0, 100))
	var cmd *exec.Cmd
	if _, err := exec.LookPath("mpv"); err == nil {
		cmd = exec.Command("mpv", "--no-video", "--really-quiet", fmt.Sprintf("--volume=%d", pct), clean)
	} else if _, err := exec.LookPath("ffplay"); err == nil {
		cmd = exec.Command("ffplay", "-nodisp", "-autoexit", "-loglevel", "quiet", "-volume", strconv.Itoa(pct), clean)
	}
	if cmd == nil || cmd.Start() != nil {
		a.mu.Unlock()
		return false
	}
	a.cmd = cmd
	a.mu.Unlock()
	go func(c *exec.Cmd) { _ = c.Wait() }(cmd)
	return true
}

type NetState struct {
	mu                 sync.RWMutex
	conn               *websocket.Conn
	writeMu            sync.Mutex
	connected          bool
	serverHost         string
	liveSpawn          []float32
	livePortals        []WorldPortal
	portalsUpdated     bool
	worldReloaded      bool
	liveRadioURL       string
	liveRadioTitle     string
	radioUpdated       bool
	serverHorrorActive bool
	horrorUpdated      bool
	luaChatEvents      [][2]string
	luaInteractEvs     [][2]string
	peers              map[string]*RemotePeer
	props              map[string]*WorldProp
	requested          map[string]bool
	assemblies         map[string]*AssetAssembler
	readyModels        []string
	invDirty           bool
	chatLog            []ChatEntry
	nick               string
	muted              bool
	blockedPeers       map[string]bool
	localPub           string
	localPos           rl.Vector3
	localYaw           float32
	localAvHash        string
	localAssets        map[string][]byte
	cacheDir           string
	itemsDir           string
	avatarsDir         string
	maxAssetB          int
	voiceQueue         [][]float32
	relayCancel        context.CancelFunc
	outgoingXfers      map[string]*OutgoingTransfer
	incomingXfers      []*IncomingTransfer
	pendingRecvFiles   map[string]*PendingIncomingFile
	lastrttMs          int64
	lastPingSentAt     time.Time
	mentionAlert       bool
}

func (n *NetState) sendJSON(v any) {
	n.mu.RLock()
	c := n.conn
	n.mu.RUnlock()
	if c == nil {
		return
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_ = c.WriteJSON(v)
}

func (n *NetState) sendBinary(payload []byte) {
	n.mu.RLock()
	c := n.conn
	n.mu.RUnlock()
	if c == nil {
		return
	}
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	_ = c.SetWriteDeadline(time.Now().Add(1 * time.Second))
	_ = c.WriteMessage(websocket.BinaryMessage, payload)
}

func (n *NetState) clearChat() {
	n.mu.Lock()
	n.chatLog = nil
	n.mu.Unlock()
}

func (n *NetState) addChatColor(line string, col rl.Color) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.chatLog = append(n.chatLog, ChatEntry{Text: sanitizeText(line, 320), Color: col, Timestamp: time.Now()})
	if len(n.chatLog) > 24 {
		n.chatLog = n.chatLog[len(n.chatLog)-24:]
	}
}

func (n *NetState) addChat(line string) {
	col := rl.NewColor(215, 224, 238, 255)
	switch {
	case strings.Contains(line, "ERR"):
		col = rl.NewColor(255, 115, 115, 255)
	case strings.HasPrefix(line, "[TRANSFER]"):
		col = rl.Gold
	case strings.HasPrefix(line, "[PORTAL]"), strings.HasPrefix(line, "[RADIO]"), strings.HasPrefix(line, "[MOTD]"), strings.HasPrefix(line, "[REKTOR87]"):
		col = rl.SkyBlue
	case strings.HasPrefix(line, "[SYS]"), strings.HasPrefix(line, "[PROP]"), strings.HasPrefix(line, "[AVATAR]"), strings.HasPrefix(line, "[EXPORT]"), strings.HasPrefix(line, "[MINTED]"), strings.HasPrefix(line, "[SCREENSHOT]"):
		col = rl.NewColor(125, 235, 165, 255)
	case strings.HasPrefix(line, "[WHISPER"):
		col = rl.NewColor(216, 160, 255, 255)
	}
	n.addChatColor(line, col)
}

func (n *NetState) pruneStale() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for h, asm := range n.assemblies {
		if time.Since(asm.CreatedAt) > 30*time.Second {
			delete(n.assemblies, h)
			delete(n.requested, h)
		}
	}
	for pub, p := range n.peers {
		if time.Since(p.LastSeen) > 45*time.Second {
			delete(n.peers, pub)
		}
	}
}

func (n *NetState) resetSession() {
	n.mu.Lock()
	cancelFn := n.relayCancel
	n.relayCancel = nil
	c := n.conn
	n.conn, n.connected = nil, false
	n.peers = make(map[string]*RemotePeer)
	n.props = make(map[string]*WorldProp)
	n.requested = make(map[string]bool)
	n.assemblies = make(map[string]*AssetAssembler)
	n.outgoingXfers = make(map[string]*OutgoingTransfer)
	n.incomingXfers = nil
	n.pendingRecvFiles = make(map[string]*PendingIncomingFile)
	n.voiceQueue = nil
	n.serverHorrorActive = false
	n.horrorUpdated = false
	n.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	if c != nil {
		_ = c.Close()
	}
}

func sendTransferWhisper(ns *NetState, targetPub string, payload TransferWhisperPayload) {
	if b, err := json.Marshal(payload); err == nil {
		ns.sendJSON(WireMsg{Type: "CHAT", Channel: "whisper", TargetPub: targetPub, Text: transferWhisperPrefix + string(b)})
	}
}

func handleTransferWhisper(ns *NetState, msg WireMsg) {
	var xfer TransferWhisperPayload
	if json.Unmarshal([]byte(strings.TrimPrefix(msg.Text, transferWhisperPrefix)), &xfer) != nil {
		return
	}
	switch xfer.Action {
	case "OFFER":
		if !isValidHex64(xfer.Hash) {
			return
		}
		ns.mu.RLock()
		myPub := ns.localPub
		ns.mu.RUnlock()
		if xfer.License == nil {
			if !strings.HasPrefix(xfer.TransferID, "npc_") {
				return
			}
		} else if err := xfer.License.Verify(xfer.Hash, myPub); err != nil {
			return
		}
		senderNick := formatPeerTag(msg.Nick, msg.PubKey)
		kind := "prop"
		if xfer.AssetKind == "avatar" {
			kind = "avatar"
		}
		ns.mu.Lock()
		ns.incomingXfers = append(ns.incomingXfers, &IncomingTransfer{
			TransferID: xfer.TransferID, FromPub: msg.PubKey, FromNick: senderNick,
			AssetKind: kind, FileName: sanitizeFileName(xfer.FileName), Hash: xfer.Hash, License: xfer.License,
		})
		ns.mu.Unlock()
		ns.addChat(fmt.Sprintf("[TRANSFER]: %s offered %s (%s) - press [Y] to accept or [N] to decline!", senderNick, xfer.FileName, kind))
	case "ACCEPT":
		ns.mu.Lock()
		out, ok := ns.outgoingXfers[xfer.TransferID]
		if ok && strings.EqualFold(out.TargetPub, msg.PubKey) {
			delete(ns.outgoingXfers, xfer.TransferID)
			isCreator := out.License != nil && strings.EqualFold(out.License.CreatorPub, ns.localPub)
			if !isCreator && out.FilePath != "" {
				_ = os.Remove(out.FilePath)
				_ = os.Remove(licensePathForGLB(out.FilePath))
				delete(ns.localAssets, out.Hash)
				ns.invDirty = true
			}
			ns.mu.Unlock()
			ns.addChat("[TRANSFER]: Recipient accepted " + out.FileName + "!")
		} else {
			ns.mu.Unlock()
		}
	case "DECLINE":
		ns.mu.Lock()
		if out, ok := ns.outgoingXfers[xfer.TransferID]; ok && strings.EqualFold(out.TargetPub, msg.PubKey) {
			delete(ns.outgoingXfers, xfer.TransferID)
			ns.mu.Unlock()
			ns.addChat("[TRANSFER]: Recipient declined " + out.FileName + ".")
		} else {
			ns.mu.Unlock()
		}
	}
}

type DirectoryEntry struct {
	ProtoVersion  int    `json:"proto_version"`
	ServerName    string `json:"server_name"`
	Title         string `json:"title"`
	Domain        string `json:"domain"`
	WorldURL      string `json:"world_url"`
	PlacementMode string `json:"placement_mode"`
	Online        int    `json:"online"`
	MaxPlayers    int    `json:"max_players"`
	Props         int    `json:"props"`
	MOTD          string `json:"motd"`
	UptimeSec     int64  `json:"uptime_sec"`

	Saved   bool `json:"-"` // one of the player's bookmarks
	Offline bool `json:"-"` // did not answer a status check
}

type DirectoryResponse struct {
	Worlds []DirectoryEntry `json:"worlds"`
}

// WorldListFile is the public seed list (directory.json in the rektor87 repo): worlds
// that are always shown, plus directory servers that report live worlds.
type WorldListFile struct {
	Directories []string         `json:"directories"`
	Worlds      []DirectoryEntry `json:"worlds"`
}

// defaultWorldListURL is fetched when the directory screen opens. Set
// world_list_url = "off" in the client config to skip it.
const defaultWorldListURL = "https://raw.githubusercontent.com/lostfile1/rektor87/main/directory.json"

const (
	maxDirectorySources = 8
	maxDirectoryWorlds  = 200
	maxStatusProbes     = 48
)

var directoryHTTPClient = &http.Client{Timeout: 4 * time.Second}

// normalizeServerAddr reduces anything a player might type or a server might send
// to "host:port" or, for a world on a multi-world server, "host:port/world".
func normalizeServerAddr(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "rektor87://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "ws://")
	s = strings.TrimPrefix(s, "wss://")
	s = strings.TrimSuffix(s, "/world.toml")
	s = strings.TrimRight(s, "/")
	host, world, _ := strings.Cut(s, "/")
	if host == "" {
		return ""
	}
	if !strings.Contains(host, ":") {
		host += ":7777"
	}
	if world = strings.ToLower(world); isWorldPathName(world) {
		return host + "/" + world
	}
	return host
}

// isWorldPathName matches the sub-world names a server accepts (a-z, 0-9, '-', '_').
func isWorldPathName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || ((c == '-' || c == '_') && i > 0)) {
			return false
		}
	}
	return true
}

// serverHostOnly is the bare host of a normalized address: what login signatures are bound to.
func serverHostOnly(addr string) string {
	hostPort, _, _ := strings.Cut(addr, "/")
	if h, _, err := net.SplitHostPort(hostPort); err == nil && h != "" {
		return h
	}
	return hostPort
}

func fetchJSONLimited(rawURL string, limit int64, v any) bool {
	resp, err := directoryHTTPClient.Get(rawURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return false
	}
	return json.Unmarshal(body, v) == nil
}

func fetchServerDirectory(serverAddr string) []DirectoryEntry {
	addr := normalizeServerAddr(serverAddr)
	if addr == "" {
		return nil
	}
	var dr DirectoryResponse
	if !fetchJSONLimited("http://"+addr+"/directory.json", 256*1024, &dr) {
		return nil
	}
	return dr.Worlds
}

// resolveWorldListURL maps the config value to the URL to fetch ("" = disabled).
func resolveWorldListURL(configured string) string {
	c := strings.TrimSpace(configured)
	switch {
	case c == "":
		return defaultWorldListURL
	case strings.EqualFold(c, "off") || strings.EqualFold(c, "none"):
		return ""
	case strings.HasPrefix(c, "https://") || strings.HasPrefix(c, "http://"):
		return c
	}
	return ""
}

func cleanDirectoryEntry(w DirectoryEntry) (DirectoryEntry, bool) {
	addr := normalizeServerAddr(w.WorldURL)
	if addr == "" {
		addr = normalizeServerAddr(w.Domain)
	}
	if addr == "" || len(addr) > 120 || strings.ContainsAny(addr, " \t\r\n\\@?#") {
		return w, false
	}
	w.WorldURL = addr
	w.Title = sanitizeText(strings.TrimSpace(w.Title), 40)
	if w.Title == "" {
		w.Title = "Untitled World"
	}
	w.PlacementMode = sanitizeText(w.PlacementMode, 16)
	w.MOTD = sanitizeText(w.MOTD, 120)
	if w.Online < 0 {
		w.Online = 0
	}
	if w.MaxPlayers < 0 {
		w.MaxPlayers = 0
	}
	return w, true
}

// gatherDirectory builds the world list for the directory screen from every source:
// the server we're on, directory servers from the config and the public seed list,
// worlds named in the seed list, and the player's bookmarks. Live directories report
// player counts themselves; seed-list worlds and bookmarks are checked directly.
func gatherDirectory(currentServer string, extraDirs []string, worldListURL string, bookmarks []string) []DirectoryEntry {
	var seed WorldListFile
	if worldListURL != "" {
		fetchJSONLimited(worldListURL, 256*1024, &seed)
	}

	var sources []string
	seenSrc := make(map[string]bool)
	for _, src := range append(append([]string{currentServer}, extraDirs...), seed.Directories...) {
		if addr := normalizeServerAddr(src); addr != "" && !seenSrc[addr] && len(sources) < maxDirectorySources {
			seenSrc[addr] = true
			sources = append(sources, addr)
		}
	}
	fetched := make([][]DirectoryEntry, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(i int, src string) {
			defer wg.Done()
			fetched[i] = fetchServerDirectory(src)
		}(i, src)
	}
	wg.Wait()

	var out []DirectoryEntry
	index := make(map[string]int)
	add := func(w DirectoryEntry) int {
		w, ok := cleanDirectoryEntry(w)
		if !ok {
			return -1
		}
		if i, dup := index[w.WorldURL]; dup {
			return i
		}
		if len(out) >= maxDirectoryWorlds {
			return -1
		}
		index[w.WorldURL] = len(out)
		out = append(out, w)
		return len(out) - 1
	}
	for _, list := range fetched {
		for _, w := range list {
			add(w)
		}
	}

	// Entries nobody vouched for live: ask each world for its own status.
	var probe []int
	needsProbe := make(map[int]bool)
	for _, w := range seed.Worlds {
		before := len(out)
		if i := add(DirectoryEntry{Title: w.Title, WorldURL: w.WorldURL, Domain: w.Domain, MOTD: w.MOTD}); i >= before && !needsProbe[i] {
			needsProbe[i] = true
			probe = append(probe, i)
		}
	}
	for _, bm := range bookmarks {
		addrPart, titlePart, hasNote := strings.Cut(bm, "|")
		lbl := "Saved Bookmark"
		if hasNote && strings.TrimSpace(titlePart) != "" {
			lbl = strings.TrimSpace(titlePart)
		}
		before := len(out)
		i := add(DirectoryEntry{Title: lbl, WorldURL: addrPart})
		if i < 0 {
			continue
		}
		out[i].Saved = true
		if i >= before && !needsProbe[i] {
			needsProbe[i] = true
			probe = append(probe, i)
		}
	}
	if len(probe) > maxStatusProbes {
		probe = probe[:maxStatusProbes]
	}
	sem := make(chan struct{}, 8)
	for _, i := range probe {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var st DirectoryEntry
			if !fetchJSONLimited("http://"+out[i].WorldURL+"/status.json", 16*1024, &st) {
				out[i].Offline = true
				return
			}
			st.WorldURL, st.Domain = out[i].WorldURL, ""
			if live, ok := cleanDirectoryEntry(st); ok {
				if out[i].Saved && out[i].Title != "Saved Bookmark" {
					live.Title = out[i].Title // keep the player's own label
				}
				live.Saved = out[i].Saved
				out[i] = live
			}
		}(i)
	}
	wg.Wait()

	// Bookmarks first, then busiest, offline last.
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.Offline != y.Offline {
			return !x.Offline
		}
		if x.Saved != y.Saved {
			return x.Saved
		}
		if x.Online != y.Online {
			return x.Online > y.Online
		}
		return strings.ToLower(x.Title) < strings.ToLower(y.Title)
	})
	return out
}

// directoryPlayersText is the PLAYERS column of the world list.
func directoryPlayersText(w DirectoryEntry) string {
	switch {
	case w.Offline:
		return "offline"
	case w.MaxPlayers > 0:
		return fmt.Sprintf("%d / %d", w.Online, w.MaxPlayers)
	}
	return fmt.Sprintf("%d", w.Online)
}

// directoryModeText is the BUILDING column: the placement mode in plain words.
func directoryModeText(w DirectoryEntry) string {
	if w.Offline {
		return ""
	}
	switch w.PlacementMode {
	case "persistent":
		return "open"
	case "ephemeral":
		return "temporary"
	case "admin_only":
		return "admins"
	case "verified_only":
		return "builders"
	case "forbid":
		return "off"
	}
	return ""
}

// directoryRowText is a one-line summary of a world (used by tests and logs).
func directoryRowText(w DirectoryEntry) string {
	row := fmt.Sprintf("%s  (%s)  -  %s", w.Title, w.WorldURL, directoryPlayersText(w))
	if mode := directoryModeText(w); mode != "" {
		row += "  -  " + mode
	}
	if w.Saved {
		row = "* " + row
	}
	return row
}

type LuaWorldEnv struct {
	L          *lua.LState
	hudBanner  string
	playerPos  rl.Vector3
	spawnPos   rl.Vector3
	peerCount  int
	props      map[string]WorldProp
	notifyFn   func(string)
	lastNotify time.Time

	// Script-driven effects. They are local to this player's client: every client
	// runs the same world.lua, so a script that moves a door moves it for everyone
	// who triggers it, without touching the saved world.
	propFX       map[string]luaPropFX
	zones        map[string]*luaZone
	zoneOrder    []string
	pendingTP    *rl.Vector3
	lastTeleport time.Time
	sounds       []luaSoundReq
	soundWindow  time.Time
	soundCount   int
}

// luaPropFX is a script's visual override for one prop.
type luaPropFX struct {
	HasPos bool
	Pos    rl.Vector3
	HasYaw bool
	Yaw    float32
	Hidden bool
}

type luaZone struct {
	Center rl.Vector3
	Radius float32
	Inside bool
}

type luaSoundReq struct {
	File   string
	Volume float32
}

const (
	luaMaxZones         = 64
	luaMaxPropFX        = 512
	luaMaxSoundsPerSec  = 6
	luaWorldCoordLimit  = 100000.0
	luaTeleportCooldown = 500 * time.Millisecond
)

// cleanWorldSoundName validates a sound file name a script asked for: a plain
// relative path inside the world folder with an audio extension.
func cleanWorldSoundName(name string) (string, bool) {
	name = strings.TrimSpace(strings.ReplaceAll(name, "\\", "/"))
	if name == "" || len(name) > 96 || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.ContainsAny(name, "?#%:@ \t\r\n") {
		return "", false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".wav", ".ogg", ".mp3", ".flac":
		return name, true
	}
	return "", false
}

func luaFiniteCoord(v lua.LNumber) (float32, bool) {
	f := float64(v)
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > luaWorldCoordLimit {
		return 0, false
	}
	return float32(f), true
}

// PropFX returns the script's override for a prop, if any.
func (e *LuaWorldEnv) PropFX(id string) (luaPropFX, bool) {
	if e == nil || len(e.propFX) == 0 {
		return luaPropFX{}, false
	}
	fx, ok := e.propFX[id]
	return fx, ok
}

// TakeTeleport returns a teleport the script asked for since the last call.
func (e *LuaWorldEnv) TakeTeleport() (rl.Vector3, bool) {
	if e == nil || e.pendingTP == nil {
		return rl.Vector3{}, false
	}
	p := *e.pendingTP
	e.pendingTP = nil
	return p, true
}

// TakeSounds returns the sounds the script asked to play since the last call.
func (e *LuaWorldEnv) TakeSounds() []luaSoundReq {
	if e == nil || len(e.sounds) == 0 {
		return nil
	}
	out := e.sounds
	e.sounds = nil
	return out
}

func newLuaWorldEnv(scriptBody string, notifyFn func(string)) *LuaWorldEnv {
	if strings.TrimSpace(scriptBody) == "" {
		return nil
	}
	// world.lua is downloaded from whatever server the player joins, so it runs in a
	// sandbox: no package/io/os libraries, capped memory-hungry helpers, and a time
	// budget per call so a hostile or buggy script can't freeze the client.
	L := lua.NewState(lua.Options{SkipOpenLibs: true})
	for _, pair := range []struct {
		n string
		f lua.LGFunction
	}{
		{lua.BaseLibName, lua.OpenBase},
		{lua.TabLibName, lua.OpenTable},
		{lua.StringLibName, lua.OpenString},
		{lua.MathLibName, lua.OpenMath},
	} {
		if err := L.CallByParam(lua.P{Fn: L.NewFunction(pair.f), NRet: 0, Protect: true}, lua.LString(pair.n)); err != nil {
			L.Close()
			return nil
		}
	}
	for _, bad := range []string{"dofile", "loadfile", "load", "loadstring", "require", "module", "package", "newproxy", "collectgarbage"} {
		L.SetGlobal(bad, lua.LNil)
	}
	if strTbl, ok := L.GetGlobal("string").(*lua.LTable); ok {
		L.SetField(strTbl, "rep", L.NewFunction(func(ls *lua.LState) int {
			str, n := ls.CheckString(1), ls.CheckInt(2)
			if n <= 0 || str == "" {
				ls.Push(lua.LString(""))
				return 1
			}
			if n > luaMaxStringBytes/len(str) {
				ls.RaiseError("string.rep result too large")
			}
			ls.Push(lua.LString(strings.Repeat(str, n)))
			return 1
		}))
	}
	env := &LuaWorldEnv{L: L, notifyFn: notifyFn, propFX: make(map[string]luaPropFX), zones: make(map[string]*luaZone)}
	worldTbl := L.NewTable()
	L.SetField(worldTbl, "player_pos", L.NewFunction(func(ls *lua.LState) int {
		ls.Push(lua.LNumber(env.playerPos.X))
		ls.Push(lua.LNumber(env.playerPos.Y))
		ls.Push(lua.LNumber(env.playerPos.Z))
		return 3
	}))
	L.SetField(worldTbl, "spawn_pos", L.NewFunction(func(ls *lua.LState) int {
		ls.Push(lua.LNumber(env.spawnPos.X))
		ls.Push(lua.LNumber(env.spawnPos.Y))
		ls.Push(lua.LNumber(env.spawnPos.Z))
		return 3
	}))
	L.SetField(worldTbl, "peer_count", L.NewFunction(func(ls *lua.LState) int {
		ls.Push(lua.LNumber(env.peerCount))
		return 1
	}))
	L.SetField(worldTbl, "time", L.NewFunction(func(ls *lua.LState) int {
		ls.Push(lua.LNumber(rl.GetTime()))
		return 1
	}))
	L.SetField(worldTbl, "set_hud", L.NewFunction(func(ls *lua.LState) int {
		env.hudBanner = sanitizeText(ls.CheckString(1), 96)
		return 0
	}))
	L.SetField(worldTbl, "notify", L.NewFunction(func(ls *lua.LState) int {
		msg := sanitizeText(ls.CheckString(1), 200)
		if msg != "" && env.notifyFn != nil && time.Since(env.lastNotify) >= 2*time.Second {
			env.lastNotify = time.Now()
			env.notifyFn("[WORLD]: " + msg)
		}
		return 0
	}))
	L.SetField(worldTbl, "prop_count", L.NewFunction(func(ls *lua.LState) int {
		ls.Push(lua.LNumber(len(env.props)))
		return 1
	}))
	L.SetField(worldTbl, "prop_pos", L.NewFunction(func(ls *lua.LState) int {
		id := ls.CheckString(1)
		if pr, ok := env.props[id]; ok {
			ls.Push(lua.LNumber(pr.Pos.X))
			ls.Push(lua.LNumber(pr.Pos.Y))
			ls.Push(lua.LNumber(pr.Pos.Z))
			return 3
		}
		ls.Push(lua.LNil)
		return 1
	}))
	L.SetField(worldTbl, "dist", L.NewFunction(func(ls *lua.LState) int {
		dx := float64(ls.CheckNumber(1) - ls.CheckNumber(4))
		dy := float64(ls.CheckNumber(2) - ls.CheckNumber(5))
		dz := float64(ls.CheckNumber(3) - ls.CheckNumber(6))
		ls.Push(lua.LNumber(math.Sqrt(dx*dx + dy*dy + dz*dz)))
		return 1
	}))
	L.SetField(worldTbl, "nearest_prop", L.NewFunction(func(ls *lua.LState) int {
		bestID, bestLbl := "", ""
		bestD := float32(1e9)
		for id, pr := range env.props {
			d := rl.Vector3Distance(env.playerPos, pr.Pos)
			if d < bestD {
				bestD = d
				bestID = id
				bestLbl = pr.Text
			}
		}
		if bestID == "" {
			ls.Push(lua.LNil)
			return 1
		}
		ls.Push(lua.LString(bestID))
		ls.Push(lua.LNumber(bestD))
		ls.Push(lua.LString(bestLbl))
		return 3
	}))
	// ---- props: look up, and move / turn / hide them for this player ----
	L.SetField(worldTbl, "props", L.NewFunction(func(ls *lua.LState) int {
		ids := make([]string, 0, len(env.props))
		for id := range env.props {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		tbl := ls.NewTable()
		for _, id := range ids {
			tbl.Append(lua.LString(id))
		}
		ls.Push(tbl)
		return 1
	}))
	L.SetField(worldTbl, "find_prop", L.NewFunction(func(ls *lua.LState) int {
		want := strings.ToLower(strings.TrimSpace(ls.CheckString(1)))
		best := ""
		if want != "" {
			for id, pr := range env.props {
				if strings.Contains(strings.ToLower(pr.Text), want) && (best == "" || id < best) {
					best = id
				}
			}
		}
		if best == "" {
			ls.Push(lua.LNil)
		} else {
			ls.Push(lua.LString(best))
		}
		return 1
	}))
	L.SetField(worldTbl, "prop_label", L.NewFunction(func(ls *lua.LState) int {
		if pr, ok := env.props[ls.CheckString(1)]; ok {
			ls.Push(lua.LString(pr.Text))
		} else {
			ls.Push(lua.LNil)
		}
		return 1
	}))
	setFX := func(ls *lua.LState, change func(fx *luaPropFX) bool) int {
		id := ls.CheckString(1)
		if _, known := env.props[id]; !known {
			ls.Push(lua.LFalse)
			return 1
		}
		fx, had := env.propFX[id]
		if !had && len(env.propFX) >= luaMaxPropFX {
			ls.Push(lua.LFalse)
			return 1
		}
		if !change(&fx) {
			ls.Push(lua.LFalse)
			return 1
		}
		env.propFX[id] = fx
		ls.Push(lua.LTrue)
		return 1
	}
	L.SetField(worldTbl, "move_prop", L.NewFunction(func(ls *lua.LState) int {
		return setFX(ls, func(fx *luaPropFX) bool {
			x, okX := luaFiniteCoord(ls.CheckNumber(2))
			y, okY := luaFiniteCoord(ls.CheckNumber(3))
			z, okZ := luaFiniteCoord(ls.CheckNumber(4))
			if !okX || !okY || !okZ {
				return false
			}
			fx.HasPos, fx.Pos = true, rl.NewVector3(x, y, z)
			return true
		})
	}))
	L.SetField(worldTbl, "turn_prop", L.NewFunction(func(ls *lua.LState) int {
		return setFX(ls, func(fx *luaPropFX) bool {
			yaw, ok := luaFiniteCoord(ls.CheckNumber(2))
			if !ok {
				return false
			}
			fx.HasYaw, fx.Yaw = true, float32(math.Mod(float64(yaw), 360))
			return true
		})
	}))
	L.SetField(worldTbl, "show_prop", L.NewFunction(func(ls *lua.LState) int {
		return setFX(ls, func(fx *luaPropFX) bool {
			fx.Hidden = !ls.ToBool(2)
			return true
		})
	}))
	L.SetField(worldTbl, "reset_prop", L.NewFunction(func(ls *lua.LState) int {
		delete(env.propFX, ls.CheckString(1))
		return 0
	}))

	// ---- zones: on_zone_enter(name) / on_zone_exit(name) fire for the local player ----
	L.SetField(worldTbl, "add_zone", L.NewFunction(func(ls *lua.LState) int {
		name := sanitizeText(ls.CheckString(1), 40)
		x, okX := luaFiniteCoord(ls.CheckNumber(2))
		y, okY := luaFiniteCoord(ls.CheckNumber(3))
		z, okZ := luaFiniteCoord(ls.CheckNumber(4))
		r, okR := luaFiniteCoord(ls.CheckNumber(5))
		_, exists := env.zones[name]
		if name == "" || !okX || !okY || !okZ || !okR || r <= 0 || (!exists && len(env.zones) >= luaMaxZones) {
			ls.Push(lua.LFalse)
			return 1
		}
		if !exists {
			env.zoneOrder = append(env.zoneOrder, name)
		}
		env.zones[name] = &luaZone{Center: rl.NewVector3(x, y, z), Radius: r}
		ls.Push(lua.LTrue)
		return 1
	}))
	L.SetField(worldTbl, "remove_zone", L.NewFunction(func(ls *lua.LState) int {
		name := sanitizeText(ls.CheckString(1), 40)
		if _, ok := env.zones[name]; ok {
			delete(env.zones, name)
			for i, n := range env.zoneOrder {
				if n == name {
					env.zoneOrder = append(env.zoneOrder[:i], env.zoneOrder[i+1:]...)
					break
				}
			}
		}
		return 0
	}))
	L.SetField(worldTbl, "in_zone", L.NewFunction(func(ls *lua.LState) int {
		z, ok := env.zones[sanitizeText(ls.CheckString(1), 40)]
		ls.Push(lua.LBool(ok && z.Inside))
		return 1
	}))

	// ---- the player: teleport (doors, lifts), and sounds from the world folder ----
	L.SetField(worldTbl, "teleport", L.NewFunction(func(ls *lua.LState) int {
		x, okX := luaFiniteCoord(ls.CheckNumber(1))
		y, okY := luaFiniteCoord(ls.CheckNumber(2))
		z, okZ := luaFiniteCoord(ls.CheckNumber(3))
		if !okX || !okY || !okZ || time.Since(env.lastTeleport) < luaTeleportCooldown {
			ls.Push(lua.LFalse)
			return 1
		}
		env.lastTeleport = time.Now()
		pos := rl.NewVector3(x, y, z)
		env.pendingTP = &pos
		ls.Push(lua.LTrue)
		return 1
	}))
	L.SetField(worldTbl, "play_sound", L.NewFunction(func(ls *lua.LState) int {
		name, ok := cleanWorldSoundName(ls.CheckString(1))
		vol := float32(ls.OptNumber(2, 1.0))
		if now := time.Now(); now.Sub(env.soundWindow) >= time.Second {
			env.soundWindow, env.soundCount = now, 0
		}
		if !ok || vol != vol || env.soundCount >= luaMaxSoundsPerSec {
			ls.Push(lua.LFalse)
			return 1
		}
		env.soundCount++
		env.sounds = append(env.sounds, luaSoundReq{File: name, Volume: clampFloat32(vol, 0, 1)})
		ls.Push(lua.LTrue)
		return 1
	}))
	L.SetGlobal("world", worldTbl)
	loadCtx, cancelLoad := context.WithTimeout(context.Background(), luaLoadBudget)
	defer cancelLoad()
	L.SetContext(loadCtx)
	err := L.DoString(scriptBody)
	L.RemoveContext()
	if err != nil {
		log.Printf("world.lua load error: %v", err)
		L.Close()
		return nil
	}
	return env
}

const (
	luaLoadBudget     = 500 * time.Millisecond // top-level script body
	luaCallBudget     = 100 * time.Millisecond // each on_tick / on_chat / on_interact call
	luaMaxStringBytes = 1 << 20
)

// callHook runs a global Lua callback under the per-call time budget. A script that
// errors or overruns is shut down (the world keeps working without it).
func (e *LuaWorldEnv) callHook(name string, args ...lua.LValue) {
	if e == nil || e.L == nil {
		return
	}
	fn := e.L.GetGlobal(name)
	if fn.Type() != lua.LTFunction {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), luaCallBudget)
	defer cancel()
	e.L.SetContext(ctx)
	err := e.L.CallByParam(lua.P{Fn: fn, NRet: 0, Protect: true}, args...)
	if e.L != nil {
		e.L.RemoveContext()
	}
	if err != nil {
		log.Printf("world.lua %s error (script disabled): %v", name, err)
		if e.notifyFn != nil {
			e.notifyFn("[WORLD]: world.lua stopped after an error in " + name)
		}
		e.Close()
	}
}

func (e *LuaWorldEnv) Tick(dt float32, pPos, sPos rl.Vector3, peers int, props map[string]WorldProp) {
	if e == nil || e.L == nil {
		return
	}
	e.playerPos = pPos
	e.spawnPos = sPos
	e.peerCount = peers
	e.props = props
	// Forget overrides for props that no longer exist.
	for id := range e.propFX {
		if _, ok := props[id]; !ok {
			delete(e.propFX, id)
		}
	}
	e.callHook("on_tick", lua.LNumber(dt))
	// Zone crossings, in the order the zones were added.
	for _, name := range append([]string(nil), e.zoneOrder...) {
		if e.L == nil {
			return
		}
		z, ok := e.zones[name]
		if !ok {
			continue
		}
		inside := rl.Vector3Distance(pPos, z.Center) <= z.Radius
		if inside == z.Inside {
			continue
		}
		z.Inside = inside
		if inside {
			e.callHook("on_zone_enter", lua.LString(name))
		} else {
			e.callHook("on_zone_exit", lua.LString(name))
		}
	}
}

func (e *LuaWorldEnv) OnInteract(propID, actorTag string) {
	e.callHook("on_interact", lua.LString(propID), lua.LString(actorTag))
}

func (e *LuaWorldEnv) OnChat(sender, text string) {
	e.callHook("on_chat", lua.LString(sender), lua.LString(text))
}

func (e *LuaWorldEnv) Close() {
	if e != nil && e.L != nil {
		e.L.Close()
		e.L = nil
	}
}

func fetchManifestAndEnv(httpBase, cacheDir string) (*WorldManifest, string, error) {
	t0 := time.Now()
	base := strings.TrimRight(httpBase, "/")
	resp, err := fastHTTPClient.Get(base + "/world.toml")
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("manifest HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, "", err
	}
	var m WorldManifest
	if _, err := toml.Decode(string(raw), &m); err != nil {
		return nil, "", err
	}
	logStage("manifest_fetched_parsed", t0)

	if m.World.Title == "" {
		m.World.Title = "Rektor87 World"
	}
	envName := strings.TrimSpace(m.Assets.Environment)
	if envName == "" {
		envName = "environment.glb"
	}
	tEnv := time.Now()
	envResp, err := fastHTTPClient.Get(base + "/" + strings.TrimLeft(filepath.ToSlash(filepath.Clean("/"+envName)), "/"))
	if err != nil {
		return nil, "", err
	}
	defer envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("environment HTTP %d", envResp.StatusCode)
	}
	envBytes, err := io.ReadAll(io.LimitReader(envResp.Body, MaxDefaultEnvBytes))
	if err != nil || validateGLB(envBytes, MaxDefaultEnvBytes) != nil {
		return nil, "", fmt.Errorf("invalid environment GLB")
	}
	h := fileSHA256(envBytes)
	outPath := filepath.Join(cacheDir, h+".glb")
	if _, statErr := os.Stat(outPath); os.IsNotExist(statErr) {
		_ = os.WriteFile(outPath, envBytes, 0644)
	}
	scriptName := strings.TrimSpace(m.Assets.Script)
	if scriptName == "" {
		scriptName = "world.lua"
	}
	scriptClean := strings.TrimLeft(filepath.ToSlash(filepath.Clean("/"+scriptName)), "/")
	// The script is cached next to the environment (same hash). Worlds that share an
	// environment file must not inherit each other's script, so a world without one
	// clears the cached copy instead of leaving the last world's behind.
	scriptPath := filepath.Join(cacheDir, h+".lua")
	gotScript := false
	if sResp, sErr := fastHTTPClient.Get(base + "/" + scriptClean); sErr == nil {
		if sResp.StatusCode == http.StatusOK {
			if sb, rErr := io.ReadAll(io.LimitReader(sResp.Body, 256*1024)); rErr == nil && len(sb) > 0 {
				gotScript = os.WriteFile(scriptPath, sb, 0644) == nil
			}
		}
		_ = sResp.Body.Close()
	}
	if !gotScript {
		_ = os.Remove(scriptPath)
	}
	logStage("environment_ready", tEnv)
	logStage("fetchManifestAndEnv_total", t0)
	return &m, outPath, nil
}

func runServerSession(ctx context.Context, wsURL, hostDomain string, kp *Keypair, ns *NetState) {
	if _, err := url.Parse(wsURL); err != nil {
		return
	}
	backoff := 250 * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		dialStart := time.Now()
		dialer := websocket.Dialer{
			HandshakeTimeout: 4 * time.Second,
			Subprotocols:     []string{"rektor87.v1", "dedicated.v1", "vektorweb.v1"},
		}
		conn, _, err := dialer.DialContext(ctx, wsURL, nil)
		if err != nil {
			ns.mu.Lock()
			ns.connected = false
			ns.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 5*time.Second {
					backoff *= 2
				}
				continue
			}
		}
		logStage("ws_dial_connected", dialStart)
		backoff = 250 * time.Millisecond
		runConnectedLoop(ctx, conn, hostDomain, kp, ns, dialStart)
		ns.mu.Lock()
		ns.connected, ns.conn = false, nil
		ns.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
			ns.addChat("[SYS]: Reconnecting to server...")
		}
	}
}

func runConnectedLoop(ctx context.Context, conn *websocket.Conn, hostDomain string, kp *Keypair, ns *NetState, dialStart time.Time) {
	defer conn.Close()
	conn.SetReadLimit(512 * 1024)

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var ch WireMsg
	if err := conn.ReadJSON(&ch); err != nil || ch.Type != "CHALLENGE" {
		return
	}

	ns.mu.RLock()
	nick := ns.nick
	avHash := ns.localAvHash
	ns.mu.RUnlock()

	powCounter := solvePoWChallenge(ch.Nonce, kp.PubHex(), ch.PowBits)
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteJSON(WireMsg{
		Type:         "AUTH",
		ProtoVersion: ProtocolVersion,
		Capabilities: []string{"3d_glb", "voice_pcm", "props", "transfers"},
		Nonce:        ch.Nonce,
		PowNonce:     powCounter,
		Timestamp:    ch.Timestamp,
		PubKey:       kp.PubHex(),
		HWID:         computeLocalHWID(kp.PubHex()),
		Nick:         nick,
		Signature:    kp.SignChallenge(ch.Nonce, ch.Timestamp, hostDomain),
		AvatarHash:   avHash,
	}); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	logStage("ws_challenge_auth_sent", dialStart)

	ns.mu.Lock()
	ns.conn, ns.connected, ns.serverHost = conn, true, hostDomain
	ns.mu.Unlock()
	ns.addChat("[SYS]: Connected to rektor87 server " + hostDomain)

	doneCh := make(chan struct{})
	defer close(doneCh)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-doneCh:
		}
	}()

	conn.SetPongHandler(func(string) error {
		ns.mu.Lock()
		if !ns.lastPingSentAt.IsZero() {
			rtt := time.Since(ns.lastPingSentAt).Milliseconds()
			if rtt >= 0 && rtt < 60000 {
				ns.lastrttMs = rtt
			}
		}
		ns.mu.Unlock()
		return nil
	})
	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType == websocket.BinaryMessage {
			if len(raw) > 33 && raw[0] == 0x02 {
				senderPub := hex.EncodeToString(raw[1:33])
				pcm := raw[33:]
				ns.mu.Lock()
				if !ns.muted && !ns.blockedPeers[senderPub] {
					gain := float32(1.0)
					if p, ok := ns.peers[senderPub]; ok {
						p.Speaking = time.Now()
						dx, dy, dz := p.Pos.X-ns.localPos.X, p.Pos.Y-ns.localPos.Y, p.Pos.Z-ns.localPos.Z
						dist := float32(math.Sqrt(float64(dx*dx + dy*dy + dz*dz)))
						if dist >= 35.0 {
							gain = 0
						} else if dist > 2.0 {
							gain = 1.0 - ((dist - 2.0) / 33.0)
						}
					}
					if gain > 0.01 && len(ns.voiceQueue) < 16 {
						pan := float32(0.0)
						if p, ok := ns.peers[senderPub]; ok {
							dx, dz := p.Pos.X-ns.localPos.X, p.Pos.Z-ns.localPos.Z
							horiz := float32(math.Hypot(float64(dx), float64(dz)))
							if horiz > 0.25 {
								yawRad := float64(ns.localYaw) * (math.Pi / 180.0)
								rightX := -float32(math.Cos(yawRad))
								rightZ := float32(math.Sin(yawRad))
								pan = clampFloat32((dx*rightX+dz*rightZ)/horiz, -1.0, 1.0)
							}
						}
						leftGain := gain * float32(math.Sqrt(float64(0.5*(1.0-pan))))
						rightGain := gain * float32(math.Sqrt(float64(0.5*(1.0+pan))))
						monoCount := len(pcm) / 2
						stereo := make([]float32, monoCount*2)
						for i := 0; i < monoCount; i++ {
							s := float32(int16(binary.LittleEndian.Uint16(pcm[i*2:]))) / 32768.0
							stereo[i*2] = s * leftGain
							stereo[i*2+1] = s * rightGain
						}
						ns.voiceQueue = append(ns.voiceQueue, stereo)
					}
				}
				ns.mu.Unlock()
			}
			continue
		}

		var msg WireMsg
		if json.Unmarshal(raw, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "WORLD_RELOAD":
			ns.mu.Lock()
			ns.worldReloaded = true
			ns.mu.Unlock()
		case "WELCOME":
			if msg.Channel != "" {
				ns.mu.Lock()
				ns.luaChatEvents = append(ns.luaChatEvents, [2]string{"__PLACEMENT__", msg.Channel})
				ns.mu.Unlock()
			}
		case "SPAWN_UPDATE":
			if finiteVec3(msg.Pos) {
				ns.mu.Lock()
				ns.liveSpawn = []float32{msg.Pos[0], msg.Pos[1], msg.Pos[2]}
				ns.mu.Unlock()
			}
		case "PORTALS_UPDATE":
			ns.mu.Lock()
			ns.livePortals = msg.Portals
			ns.portalsUpdated = true
			ns.mu.Unlock()
		case "RADIO_UPDATE":
			ns.mu.Lock()
			ns.liveRadioURL = strings.TrimSpace(msg.Data)
			ns.liveRadioTitle = sanitizeText(msg.Text, 48)
			ns.radioUpdated = true
			ns.mu.Unlock()
		case "HORROR_UPDATE":
			act := strings.EqualFold(strings.TrimSpace(msg.Data), "true") || strings.TrimSpace(msg.Data) == "1"
			ns.mu.Lock()
			ns.serverHorrorActive = act
			ns.horrorUpdated = true
			ns.mu.Unlock()
		case "ERROR":
			ns.addChat(fmt.Sprintf("[SERVER %s]: %s", msg.Code, msg.Message))
		case "STATE":
			if finiteVec3(msg.Pos) && isValidHex64(msg.PubKey) {
				ns.mu.Lock()
				if ns.blockedPeers[msg.PubKey] {
					ns.mu.Unlock()
					continue
				}
				p, ok := ns.peers[msg.PubKey]
				if !ok {
					p = &RemotePeer{
						PubKey: msg.PubKey,
						Pos:    rl.NewVector3(msg.Pos[0], msg.Pos[1], msg.Pos[2]),
						Yaw:    msg.Yaw, TargetPos: rl.NewVector3(msg.Pos[0], msg.Pos[1], msg.Pos[2]),
						TargetYaw: msg.Yaw, HasPos: true,
					}
					ns.peers[msg.PubKey] = p
				}
				if msg.Nick != "" {
					p.Nick = sanitizeText(msg.Nick, 24)
				} else if p.Nick == "" {
					p.Nick = msg.PubKey[:8]
				}
				p.TargetPos = rl.NewVector3(msg.Pos[0], msg.Pos[1], msg.Pos[2])
				p.TargetYaw = msg.Yaw
				p.HasPos = true
				p.AvatarHash = msg.AvatarHash
				p.AnimClip = msg.AnimClip
				if msg.Scale >= 0.25 && msg.Scale <= 4.0 {
					p.AvatarScale = msg.Scale
				} else if p.AvatarScale <= 0 {
					p.AvatarScale = 1.0
				}
				p.LastSeen = time.Now()
				needAsset := false
				if isValidHex64(msg.AvatarHash) && !ns.requested[msg.AvatarHash] {
					ns.requested[msg.AvatarHash] = true
					if _, err := os.Stat(filepath.Join(ns.cacheDir, msg.AvatarHash+".glb")); err == nil {
						ns.readyModels = append(ns.readyModels, msg.AvatarHash)
					} else {
						needAsset = true
					}
				}
				ns.mu.Unlock()
				if needAsset {
					ns.sendJSON(WireMsg{Type: "REQ_ASSET", TargetPub: msg.PubKey, Hash: msg.AvatarHash})
				}
			}
		case "PROP_SPAWN":
			if finiteVec3(msg.Pos) && isValidHex64(msg.Hash) && msg.PropID != "" {
				sc := msg.Scale
				if sc <= 0 {
					sc = 1.0
				} else if sc > 25.0 {
					sc = 25.0
				}
				ns.mu.Lock()
				if ns.blockedPeers[msg.PubKey] {
					ns.mu.Unlock()
					continue
				}
				ns.props[msg.PropID] = &WorldProp{
					PropID: msg.PropID, Owner: msg.PubKey, Hash: msg.Hash, Text: sanitizeText(msg.Text, 80),
					Pos: rl.NewVector3(msg.Pos[0], msg.Pos[1], msg.Pos[2]),
					Yaw: msg.Yaw, Pitch: msg.Pitch, Roll: msg.Roll, Scale: sc, AnimClip: msg.AnimClip,
				}
				needAsset := false
				if !ns.requested[msg.Hash] {
					ns.requested[msg.Hash] = true
					if _, err := os.Stat(filepath.Join(ns.cacheDir, msg.Hash+".glb")); err == nil {
						ns.readyModels = append(ns.readyModels, msg.Hash)
					} else {
						needAsset = true
					}
				} else if _, err := os.Stat(filepath.Join(ns.cacheDir, msg.Hash+".glb")); err == nil {
					ns.readyModels = append(ns.readyModels, msg.Hash)
				}
				ns.mu.Unlock()
				if needAsset {
					ns.sendJSON(WireMsg{Type: "REQ_ASSET", TargetPub: msg.PubKey, Hash: msg.Hash})
				}
			}
		case "PROP_ANIM":
			ns.mu.Lock()
			if pr, ok := ns.props[msg.PropID]; ok {
				pr.AnimClip = msg.AnimClip
			}
			ns.mu.Unlock()
		case "PROP_INTERACT":
			if msg.PropID != "" {
				actor := formatPeerTag(msg.Nick, msg.PubKey)
				ns.mu.Lock()
				if len(ns.luaInteractEvs) < 32 {
					ns.luaInteractEvs = append(ns.luaInteractEvs, [2]string{msg.PropID, actor})
				}
				ns.mu.Unlock()
			}
		case "PROP_TEXT":
			ns.mu.Lock()
			if pr, ok := ns.props[msg.PropID]; ok {
				pr.Text = sanitizeText(msg.Text, 80)
			}
			ns.mu.Unlock()
		case "PROP_REMOVE":
			ns.mu.Lock()
			delete(ns.props, msg.PropID)
			ns.mu.Unlock()
		case "TRADE_REQ", "TRADE_OFFER":
			if isValidHex64(msg.PubKey) && !strings.EqualFold(msg.PubKey, kp.PubHex()) {
				hLower := strings.ToLower(strings.TrimSpace(msg.Hash))
				if hLower == "" {
					hLower = strings.ToLower(strings.TrimSpace(msg.PropHash))
				}
				ns.mu.RLock()
				blocked := ns.blockedPeers[strings.ToLower(msg.PubKey)]
				myPub := ns.localPub
				ns.mu.RUnlock()
				if !blocked && strings.EqualFold(msg.TargetPub, myPub) && isValidHex64(hLower) {
					tid := strings.TrimSpace(msg.TradeID)
					if tid == "" {
						tid = fmt.Sprintf("npc_%s_%s", strings.ToLower(msg.PubKey[:8]), hLower[:8])
					}
					propName := sanitizeFileName(msg.ItemName)
					if propName == "asset.glb" && strings.TrimSpace(msg.Nick) != "" {
						propName = sanitizeFileName(msg.Nick)
					}
					if !strings.HasSuffix(strings.ToLower(propName), ".glb") {
						propName += ".glb"
					}
					ns.mu.Lock()
					dup := false
					for _, ex := range ns.incomingXfers {
						if ex.TransferID == tid && strings.EqualFold(ex.Hash, hLower) {
							dup = true
							break
						}
					}
					if !dup {
						ns.incomingXfers = append(ns.incomingXfers, &IncomingTransfer{
							TransferID: tid,
							FromPub:    strings.ToLower(msg.PubKey),
							FromNick:   formatPeerTag(msg.Nick, msg.PubKey),
							AssetKind:  "prop",
							FileName:   propName,
							Hash:       hLower,
						})
					}
					ns.mu.Unlock()
					if !dup {
						ns.addChat(fmt.Sprintf("[TRANSFER]: %s offered prop %s - press [Y] to accept or [N] to decline!", formatPeerTag(msg.Nick, msg.PubKey), propName))
					}
				}
			}
		case "REQ_ASSET":
			if !isValidHex64(msg.Hash) || !isValidHex64(msg.PubKey) {
				continue
			}
			ns.mu.RLock()
			if ns.blockedPeers[msg.PubKey] {
				ns.mu.RUnlock()
				continue
			}
			data, ok := ns.localAssets[msg.Hash]
			ns.mu.RUnlock()
			if ok && len(data) > 0 {
				go func(requester, h string, blob []byte) {
					const chunkSize = 64 * 1024
					total := (len(blob) + chunkSize - 1) / chunkSize
					for i := 0; i < total; i++ {
						end := i*chunkSize + chunkSize
						if end > len(blob) {
							end = len(blob)
						}
						ns.sendJSON(WireMsg{
							Type: "ASSET_CHUNK", TargetPub: requester, Hash: h,
							Seq: i, Total: total, Data: base64.StdEncoding.EncodeToString(blob[i*chunkSize : end]),
						})
						if (i+1)%4 == 0 {
							time.Sleep(2 * time.Millisecond)
						}
					}
				}(msg.PubKey, msg.Hash, data)
			}
		case "ASSET_CHUNK":
			if isValidHex64(msg.Hash) && msg.Total > 0 && msg.Total <= 512 && msg.Seq >= 0 && msg.Seq < msg.Total {
				rawChunk, err := base64.StdEncoding.DecodeString(msg.Data)
				if err == nil {
					hLower := strings.ToLower(msg.Hash)
					ns.mu.Lock()
					asm, ok := ns.assemblies[hLower]
					if !ok {
						asm = &AssetAssembler{Total: msg.Total, Chunks: make(map[int][]byte), CreatedAt: time.Now()}
						ns.assemblies[hLower] = asm
					}
					asm.Chunks[msg.Seq] = rawChunk
					if len(asm.Chunks) == asm.Total {
						var full []byte
						for i := 0; i < asm.Total; i++ {
							full = append(full, asm.Chunks[i]...)
						}
						delete(ns.assemblies, hLower)
						if strings.EqualFold(fileSHA256(full), hLower) && validateGLB(full, ns.maxAssetB) == nil {
							_ = os.WriteFile(filepath.Join(ns.cacheDir, hLower+".glb"), full, 0644)
							ns.localAssets[hLower] = full
							ns.readyModels = append(ns.readyModels, hLower)
							pending := ns.pendingRecvFiles[hLower]
							delete(ns.pendingRecvFiles, hLower)
							myPub := ns.localPub
							log.Printf("[TIMING] asset_reassembled          hash=%s chunks=%d elapsed=%dms",
								hLower[:8], asm.Total, time.Since(asm.CreatedAt).Milliseconds())
							if pending != nil && (pending.License == nil || pending.License.Verify(hLower, myPub) == nil) {
								destDir := ns.itemsDir
								if pending.AssetKind == "avatar" {
									destDir = ns.avatarsDir
								}
								safeName := sanitizeFileName(pending.FileName)
								if !strings.HasSuffix(strings.ToLower(safeName), ".glb") {
									safeName = hLower[:12] + ".glb"
								}
								destGLB := filepath.Join(destDir, safeName)
								_ = os.WriteFile(destGLB, full, 0644)
								if pending.License != nil {
									_ = saveAssetLicense(licensePathForGLB(destGLB), pending.License)
								}
								ns.invDirty = true
								ns.mu.Unlock()
								ns.addChat(fmt.Sprintf("[TRANSFER]: Saved %s + signed license to %s inventory!", safeName, pending.AssetKind))
								continue
							}
						}
					}
					ns.mu.Unlock()
				}
			}
		case "CHAT":
			if msg.PubKey == "" {
				tag := sanitizeText(msg.Nick, 16)
				if tag == "" {
					tag = "REKTOR87"
				}
				ns.addChat(fmt.Sprintf("[%s]: %s", tag, msg.Text))
				continue
			}
			ns.mu.RLock()
			isBlocked := ns.blockedPeers[msg.PubKey]
			ns.mu.RUnlock()
			if isBlocked {
				continue
			}
			if msg.Channel == "whisper" && strings.HasPrefix(msg.Text, transferWhisperPrefix) {
				handleTransferWhisper(ns, msg)
				continue
			}
			label := formatPeerTag(msg.Nick, msg.PubKey)
			prefix := ""
			if msg.Channel == "proximity" {
				prefix = "LOCAL "
			} else if msg.Channel == "whisper" {
				prefix = "WHISPER "
			}
			ns.mu.RLock()
			myNick := strings.ToLower(strings.TrimSpace(ns.nick))
			myShort := strings.ToLower(ns.localPub[:minInt(6, len(ns.localPub))])
			ns.mu.RUnlock()
			lowTxt := strings.ToLower(msg.Text)
			isMention := (myNick != "" && strings.Contains(lowTxt, myNick)) || (myShort != "" && strings.Contains(lowTxt, "#"+myShort))
			if msg.Channel == "global" && quietModeFlag.Load() {
				continue
			}
			if msg.Channel == "global" && strings.HasPrefix(msg.Text, "* ") {
				ns.addChatColor(fmt.Sprintf("* %s %s", label, strings.TrimPrefix(msg.Text, "* ")), rl.NewColor(235, 195, 120, 255))
			} else if isMention {
				ns.addChatColor(fmt.Sprintf("[%s%s]: %s", prefix, label, msg.Text), rl.Gold)
				ns.mu.Lock()
				ns.mentionAlert = true
				ns.mu.Unlock()
			} else {
				ns.addChat(fmt.Sprintf("[%s%s]: %s", prefix, label, msg.Text))
			}
			ns.mu.Lock()
			if len(ns.luaChatEvents) < 16 {
				ns.luaChatEvents = append(ns.luaChatEvents, [2]string{label, msg.Text})
			}
			ns.mu.Unlock()
		case "LEAVE":
			ns.mu.Lock()
			delete(ns.peers, msg.PubKey)
			ns.mu.Unlock()
		}
	}
}

func startMicCapture(ctx context.Context, ns *NetState, pttActive *bool, mu *sync.Mutex) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "freebsd", "openbsd":
		if _, err := exec.LookPath("aucat"); err == nil {
			cmd = exec.CommandContext(ctx, "aucat", "-r", "16000", "-c", "1", "-e", "s16le", "-o", "-")
		}
	case "linux":
		if _, err := exec.LookPath("arecord"); err == nil {
			cmd = exec.CommandContext(ctx, "arecord", "-q", "-f", "S16_LE", "-r", "16000", "-c", "1", "-t", "raw")
		}
	}
	if cmd != nil {
		if stdout, err := cmd.StdoutPipe(); err == nil && cmd.Start() == nil {
			go func() {
				defer func() { _ = cmd.Wait() }()
				frame := make([]byte, 2048)
				for {
					if _, err := io.ReadFull(stdout, frame); err != nil {
						return
					}
					mu.Lock()
					tx := *pttActive
					mu.Unlock()
					if tx {
						pkt := make([]byte, 1+len(frame))
						pkt[0] = 0x02
						copy(pkt[1:], frame)
						ns.sendBinary(pkt)
					}
				}
			}()
			return
		}
	}
}

func licensePathForGLB(glbPath string) string {
	ext := filepath.Ext(glbPath)
	if ext != "" {
		return strings.TrimSuffix(glbPath, ext) + ".license.json"
	}
	return glbPath + ".license.json"
}

func sanitizeFileName(raw string) string {
	base := filepath.Base(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "asset.glb"
	}
	return out
}

func formatByteSize(b int64) string {
	if b >= 1024*1024 {
		return fmt.Sprintf("%.2f MB", float64(b)/(1024.0*1024.0))
	}
	if b >= 1024 {
		return fmt.Sprintf("%.1f KB", float64(b)/1024.0)
	}
	return fmt.Sprintf("%d B", b)
}

func formatPeerTag(nick, pubKey string) string {
	cleanNick := sanitizeText(strings.TrimSpace(nick), 24)
	pubLower := strings.ToLower(strings.TrimSpace(pubKey))
	shortPub := pubLower
	if len(shortPub) > 6 {
		shortPub = shortPub[:6]
	}
	if cleanNick == "" {
		if len(pubLower) >= 8 {
			return pubLower[:8]
		}
		return shortPub
	}
	if shortPub == "" || (len(pubLower) >= 8 && strings.EqualFold(cleanNick, pubLower[:8])) {
		return cleanNick
	}
	return fmt.Sprintf("%s#%s", cleanNick, shortPub)
}

func rescanAllInventories(avatarsDir, itemsDir, cacheDir, pubHex string, localAssets map[string][]byte, models map[string]rl.Model) ([]InventoryItem, []InventoryItem) {
	av := scanInventoryFolder(avatarsDir, "avatar", cacheDir, pubHex, 24*1024*1024, localAssets)
	pr := scanInventoryFolder(itemsDir, "prop", cacheDir, pubHex, 20*1024*1024, localAssets)
	populateInventoryBounds(av, models)
	populateInventoryBounds(pr, models)
	return av, pr
}

func scanInventoryFolder(folder, kind, cacheDir, localPubKey string, maxBytes int, localAssets map[string][]byte) []InventoryItem {
	var out []InventoryItem
	entries, err := os.ReadDir(folder)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".glb") {
			continue
		}
		p := filepath.Join(folder, e.Name())
		b, err := os.ReadFile(p)
		if err != nil || validateGLB(b, maxBytes) != nil {
			continue
		}
		h := fileSHA256(b)
		var lic *AssetLicense
		if l, err := loadAssetLicense(licensePathForGLB(p)); err == nil {
			lic = l
		}
		statusTag := ""
		canSend := true
		isCreator := true
		if lic != nil {
			if err := lic.Verify(h, localPubKey); err != nil {
				continue
			}
			isCreator = strings.EqualFold(lic.CreatorPub, localPubKey)
			if isCreator {
				statusTag = " [CREATOR]"
				canSend = true
			} else if lic.Transferable {
				statusTag = " [RESELLABLE]"
				canSend = true
			} else {
				statusTag = " [NO-RESALE]"
				canSend = false
			}
		}
		localAssets[h] = b
		_ = os.WriteFile(filepath.Join(cacheDir, h+".glb"), b, 0644)
		out = append(out, InventoryItem{
			Name: e.Name(), Path: p, Hash: h, Kind: kind, SizeBytes: int64(len(b)),
			License: lic, StatusTag: statusTag, CanSend: canSend, IsCreator: isCreator,
		})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func safeSpawnPosition(worldModel rl.Model, requested rl.Vector3) rl.Vector3 {
	const eyeHeight = float32(1.65)
	probeOrigin := rl.NewVector3(requested.X, requested.Y+6.0, requested.Z)
	downRay := rl.NewRay(probeOrigin, rl.NewVector3(0, -1, 0))
	bestGround := float32(-9999.0)
	if requested.X >= -32.0 && requested.X <= 32.0 && requested.Z >= -32.0 && requested.Z <= 32.0 {
		bestGround = 0.0
	}
	for i := int32(0); i < worldModel.MeshCount; i++ {
		hit := rl.GetRayCollisionMesh(downRay, worldModel.GetMeshes()[i], worldModel.Transform)
		if hit.Hit && hit.Distance <= 14.0 && hit.Point.Y > bestGround {
			bestGround = hit.Point.Y
		}
	}
	if bestGround > -9000.0 && requested.Y < bestGround+eyeHeight {
		return rl.NewVector3(requested.X, bestGround+eyeHeight+0.05, requested.Z)
	}
	return requested
}

func resolveFlyMovement(cam *rl.Camera3D, headAnchor *rl.Vector3, dt float32, mouseSens float32, thirdPerson bool, thirdPersonDist float32) {
	const (
		flySpeed   = 11.0
		sprintMult = 2.0
	)
	delta := rl.GetMouseDelta()
	forward := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
	yaw, pitch := -delta.X*mouseSens, -delta.Y*mouseSens
	cosY, sinY := float32(math.Cos(float64(yaw))), float32(math.Sin(float64(yaw)))
	fYaw := rl.NewVector3(forward.X*cosY+forward.Z*sinY, forward.Y, -forward.X*sinY+forward.Z*cosY)
	newY := clampFloat32(fYaw.Y+pitch, -0.95, 0.95)
	lookDir := rl.Vector3Normalize(rl.NewVector3(fYaw.X, newY, fYaw.Z))
	flatFwd := rl.Vector3Normalize(rl.NewVector3(lookDir.X, 0, lookDir.Z))
	flatRight := rl.Vector3Normalize(rl.NewVector3(-flatFwd.Z, 0, flatFwd.X))

	wish := rl.Vector3Zero()
	if rl.IsKeyDown(rl.KeyW) {
		wish = rl.Vector3Add(wish, lookDir)
	}
	if rl.IsKeyDown(rl.KeyS) {
		wish = rl.Vector3Subtract(wish, lookDir)
	}
	if rl.IsKeyDown(rl.KeyD) {
		wish = rl.Vector3Add(wish, flatRight)
	}
	if rl.IsKeyDown(rl.KeyA) {
		wish = rl.Vector3Subtract(wish, flatRight)
	}
	if rl.IsKeyDown(rl.KeySpace) {
		wish.Y += 1.0
	}
	if rl.IsKeyDown(rl.KeyLeftControl) {
		wish.Y -= 1.0
	}

	speed := float32(flySpeed)
	if rl.IsKeyDown(rl.KeyLeftShift) {
		speed *= sprintMult
	}
	headPos := *headAnchor
	if rl.Vector3Length(wish) > 0.001 {
		step := rl.Vector3Scale(rl.Vector3Normalize(wish), speed*dt)
		headPos = rl.Vector3Add(headPos, step)
	}
	*headAnchor = headPos
	if thirdPerson {
		camBack := rl.Vector3Scale(lookDir, -1.0)
		cam.Position = rl.Vector3Add(headPos, rl.Vector3Scale(camBack, thirdPersonDist))
		cam.Target = rl.Vector3Add(headPos, lookDir)
	} else {
		cam.Position = headPos
		cam.Target = rl.Vector3Add(headPos, lookDir)
	}
}

func resolveWalkMovement(cam *rl.Camera3D, headAnchor *rl.Vector3, spawnPos rl.Vector3, worldModel rl.Model, propBoxes []rl.BoundingBox, dt float32, mouseSens float32, velY *float32, grounded *bool, thirdPerson bool, thirdPersonDist float32) {
	const (
		moveSpeed  = 6.5
		sprintMult = 1.75
		eyeHeight  = 1.65
		gravity    = 22.0
		jumpSpeed  = 7.8
		wallRadius = 0.45
		stepHeight = 0.55
	)
	delta := rl.GetMouseDelta()
	forward := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
	yaw, pitch := -delta.X*mouseSens, -delta.Y*mouseSens
	cosY, sinY := float32(math.Cos(float64(yaw))), float32(math.Sin(float64(yaw)))
	fYaw := rl.NewVector3(forward.X*cosY+forward.Z*sinY, forward.Y, -forward.X*sinY+forward.Z*cosY)
	newY := clampFloat32(fYaw.Y+pitch, -0.95, 0.95)
	lookDir := rl.Vector3Normalize(rl.NewVector3(fYaw.X, newY, fYaw.Z))
	flatFwd := rl.Vector3Normalize(rl.NewVector3(lookDir.X, 0, lookDir.Z))
	flatRight := rl.Vector3Normalize(rl.NewVector3(-flatFwd.Z, 0, flatFwd.X))

	wish := rl.Vector3Zero()
	if rl.IsKeyDown(rl.KeyW) {
		wish = rl.Vector3Add(wish, flatFwd)
	}
	if rl.IsKeyDown(rl.KeyS) {
		wish = rl.Vector3Subtract(wish, flatFwd)
	}
	if rl.IsKeyDown(rl.KeyD) {
		wish = rl.Vector3Add(wish, flatRight)
	}
	if rl.IsKeyDown(rl.KeyA) {
		wish = rl.Vector3Subtract(wish, flatRight)
	}

	speed := float32(moveSpeed)
	if rl.IsKeyDown(rl.KeyLeftShift) {
		speed *= sprintMult
	}
	headPos := *headAnchor
	if rl.Vector3Length(wish) > 0.001 {
		step := rl.Vector3Scale(rl.Vector3Normalize(wish), speed*dt)
		moveDir := rl.Vector3Normalize(step)
		wallRay := rl.NewRay(rl.NewVector3(headPos.X, headPos.Y-eyeHeight+stepHeight, headPos.Z), moveDir)
		blocked := false
		for i := int32(0); i < worldModel.MeshCount; i++ {
			hit := rl.GetRayCollisionMesh(wallRay, worldModel.GetMeshes()[i], worldModel.Transform)
			if hit.Hit && hit.Distance < wallRadius+rl.Vector3Length(step) {
				blocked = true
				break
			}
		}
		if !blocked && len(propBoxes) > 0 {
			nextX, nextZ := headPos.X+step.X, headPos.Z+step.Z
			footCheck := headPos.Y - eyeHeight + stepHeight
			for _, pb := range propBoxes {
				if footCheck < pb.Max.Y && headPos.Y > pb.Min.Y {
					if nextX+wallRadius > pb.Min.X && nextX-wallRadius < pb.Max.X &&
						nextZ+wallRadius > pb.Min.Z && nextZ-wallRadius < pb.Max.Z {
						blocked = true
						break
					}
				}
			}
		}
		if !blocked {
			headPos.X += step.X
			headPos.Z += step.Z
		}
	}
	if *grounded && rl.IsKeyPressed(rl.KeySpace) {
		*velY = jumpSpeed
		*grounded = false
	}
	*velY -= gravity * dt
	headPos.Y += (*velY) * dt

	footY := headPos.Y - eyeHeight
	downRay := rl.NewRay(rl.NewVector3(headPos.X, footY+stepHeight, headPos.Z), rl.NewVector3(0, -1, 0))
	groundY := float32(-9999.0)
	if headPos.X >= -32 && headPos.X <= 32 && headPos.Z >= -32 && headPos.Z <= 32 {
		groundY = 0
	}
	for i := int32(0); i < worldModel.MeshCount; i++ {
		hit := rl.GetRayCollisionMesh(downRay, worldModel.GetMeshes()[i], worldModel.Transform)
		if hit.Hit && hit.Point.Y > groundY && hit.Distance <= stepHeight+0.45 {
			groundY = hit.Point.Y
		}
	}
	for _, pb := range propBoxes {
		if headPos.X+0.25 >= pb.Min.X && headPos.X-0.25 <= pb.Max.X &&
			headPos.Z+0.25 >= pb.Min.Z && headPos.Z-0.25 <= pb.Max.Z {
			if pb.Max.Y > groundY && pb.Max.Y <= footY+stepHeight {
				groundY = pb.Max.Y
			}
		}
	}
	if groundY > -9000.0 && footY <= groundY && *velY <= 0 {
		headPos.Y = groundY + eyeHeight
		*velY = 0
		*grounded = true
	} else {
		*grounded = false
	}
	if headPos.Y < -25.0 {
		headPos = spawnPos
		*velY = 0
	}
	*headAnchor = headPos
	if thirdPerson {
		camBack := rl.Vector3Scale(lookDir, -1.0)
		camDist := thirdPersonDist
		camRay := rl.NewRay(headPos, camBack)
		for i := int32(0); i < worldModel.MeshCount; i++ {
			hit := rl.GetRayCollisionMesh(camRay, worldModel.GetMeshes()[i], worldModel.Transform)
			if hit.Hit && hit.Distance < camDist && hit.Distance > 0.35 {
				camDist = hit.Distance - 0.25
			}
		}
		cam.Position = rl.Vector3Add(headPos, rl.Vector3Scale(camBack, camDist))
		cam.Target = rl.Vector3Add(headPos, lookDir)
	} else {
		cam.Position = headPos
		cam.Target = rl.Vector3Add(headPos, lookDir)
	}
}

func drawMiniRadar(cx, cy, radius int32, cam rl.Camera3D, lookVec rl.Vector3, ns *NetState, portals []WorldPortal) {
	rl.DrawCircle(cx, cy, float32(radius), rl.NewColor(11, 15, 24, 225))
	rl.DrawCircleLines(cx, cy, float32(radius), rl.NewColor(75, 105, 145, 235))
	rl.DrawCircleLines(cx, cy, float32(radius)*0.55, rl.NewColor(45, 62, 88, 160))
	rl.DrawLine(cx-radius+6, cy, cx+radius-6, cy, rl.NewColor(40, 55, 78, 140))
	rl.DrawLine(cx, cy-radius+6, cx, cy+radius-6, rl.NewColor(40, 55, 78, 140))
	rl.DrawCircle(cx, cy, 3.5, rl.Lime)

	flatLook := rl.Vector3Normalize(rl.NewVector3(lookVec.X, 0, lookVec.Z))
	rl.DrawLine(cx, cy, cx+int32(flatLook.X*18), cy+int32(flatLook.Z*18), rl.Lime)

	for _, portal := range portals {
		if len(portal.Pos) != 3 {
			continue
		}
		dx, dz := (portal.Pos[0]-cam.Position.X)*1.5, (portal.Pos[2]-cam.Position.Z)*1.5
		dist := float32(math.Sqrt(float64(dx*dx + dz*dz)))
		if dist > float32(radius-5) {
			sc := float32(radius-5) / dist
			dx *= sc
			dz *= sc
		}
		rl.DrawCircleLines(cx+int32(dx), cy+int32(dz), 4.0, rl.NewColor(110, 220, 255, 230))
	}

	ns.mu.RLock()
	defer ns.mu.RUnlock()
	for _, peer := range ns.peers {
		if time.Since(peer.LastSeen) > 10*time.Second || ns.blockedPeers[peer.PubKey] {
			continue
		}
		dx, dz := (peer.Pos.X-cam.Position.X)*1.5, (peer.Pos.Z-cam.Position.Z)*1.5
		dist := float32(math.Sqrt(float64(dx*dx + dz*dz)))
		if dist > float32(radius-5) {
			sc := float32(radius-5) / dist
			dx *= sc
			dz *= sc
		}
		col := rl.SkyBlue
		if time.Since(peer.Speaking) < 250*time.Millisecond {
			col = rl.Gold
		}
		rl.DrawCircle(cx+int32(dx), cy+int32(dz), 3.5, col)
	}
}

func unicodeToLowerASCII(ch int32) rune {
	if ch >= 'A' && ch <= 'Z' {
		return rune(ch + ('a' - 'A'))
	}
	return rune(ch)
}

func clampFloat32(v, minV, maxV float32) float32 {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func chosenPathExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func isValidHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func finiteVec3(p []float32) bool {
	if len(p) != 3 {
		return false
	}
	for _, v := range p {
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return false
		}
	}
	return true
}

func sanitizeFloat32(v, fallback float32) float32 {
	if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
		return fallback
	}
	return v
}

func sanitizeVec3(v rl.Vector3, fallback rl.Vector3) rl.Vector3 {
	return rl.NewVector3(
		sanitizeFloat32(v.X, fallback.X),
		sanitizeFloat32(v.Y, fallback.Y),
		sanitizeFloat32(v.Z, fallback.Z),
	)
}

func main() {
	serverAddr := flag.String("server", "127.0.0.1:7777", "Rektor87 dedicated server host:port")
	nickFlag := flag.String("nick", "", "Player display name")
	avatarPath := flag.String("avatar", "", "Optional path to local .glb avatar")
	propPath := flag.String("prop", "", "Optional path to local .glb prop")
	profileFlag := flag.String("profile", "", "Optional profile suffix (e.g. peer2 -> ~/.rektor87-client-peer2)")
	noMic := flag.Bool("nomic", false, "Disable microphone capture")
	flag.Parse()

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	home, _ := os.UserHomeDir()
	dirName := ".rektor87-client"
	if *profileFlag != "" {
		dirName = ".rektor87-client-" + sanitizeFileName(*profileFlag)
	}
	baseDir := filepath.Join(home, dirName)
	cacheDir := filepath.Join(baseDir, "cache")
	avatarsDir := filepath.Join(baseDir, "avatars")
	itemsDir := filepath.Join(baseDir, "items")
	exportsDir := filepath.Join(baseDir, "exports")
	_ = os.MkdirAll(cacheDir, 0755)
	_ = os.MkdirAll(avatarsDir, 0755)
	_ = os.MkdirAll(itemsDir, 0755)
	_ = os.MkdirAll(exportsDir, 0755)
	if lf, err := os.OpenFile(filepath.Join(baseDir, "client.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		defer lf.Close()
		log.SetOutput(io.MultiWriter(os.Stderr, lf))
		log.Printf("=== rektor87 client session started (profile=%q) ===", *profileFlag)
	}

	settingsPath := filepath.Join(baseDir, "settings.toml")
	_, statErr := os.Stat(settingsPath)
	isFirstRun := os.IsNotExist(statErr)
	cfg := loadClientSettings(settingsPath)
	if isFirstRun {
		saveClientSettings(settingsPath, cfg)
	}

	kp, err := loadOrCreateKeypair(baseDir)
	if err != nil {
		log.Fatalf("identity error: %v", err)
	}

	nick := sanitizeText(strings.TrimSpace(*nickFlag), 24)
	if nick == "" {
		if saved := sanitizeText(strings.TrimSpace(cfg.Nick), 24); saved != "" {
			nick = saved
		} else {
			nick = kp.PubHex()[:8]
		}
	}

	for _, sa := range []struct{ file, style string }{
		{"sentinel_cyan.glb", "sentinel"},
		{"nomad_amber.glb", "nomad"},
		{"oracle_crimson.glb", "oracle"},
	} {
		p := filepath.Join(avatarsDir, sa.file)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			_ = os.WriteFile(p, buildStarterAvatarGLB(sa.style), 0644)
		}
	}
	defaultPropPath := filepath.Join(itemsDir, "crate.glb")
	if _, err := os.Stat(defaultPropPath); os.IsNotExist(err) {
		_ = os.WriteFile(defaultPropPath, buildBoxGLB(0.9, 0.9, 0.9), 0644)
	}

	localAssets := make(map[string][]byte)
	avatarInv := scanInventoryFolder(avatarsDir, "avatar", cacheDir, kp.PubHex(), 24*1024*1024, localAssets)
	propInv := scanInventoryFolder(itemsDir, "prop", cacheDir, kp.PubHex(), 20*1024*1024, localAssets)

	if *propPath != "" {
		if b, err := os.ReadFile(*propPath); err == nil && validateGLB(b, 20*1024*1024) == nil {
			h := fileSHA256(b)
			localAssets[h] = b
			_ = os.WriteFile(filepath.Join(cacheDir, h+".glb"), b, 0644)
			propInv = append([]InventoryItem{{Name: filepath.Base(*propPath), Path: *propPath, Hash: h, Kind: "prop", SizeBytes: int64(len(b)), CanSend: true, IsCreator: true}}, propInv...)
		}
	}

	localAvHash := "none"
	if *avatarPath != "" {
		if b, err := os.ReadFile(*avatarPath); err == nil && validateGLB(b, 24*1024*1024) == nil {
			localAvHash = fileSHA256(b)
			localAssets[localAvHash] = b
			_ = os.WriteFile(filepath.Join(cacheDir, localAvHash+".glb"), b, 0644)
		}
	} else if isValidHex64(cfg.AvatarHash) {
		if _, ok := localAssets[cfg.AvatarHash]; ok {
			localAvHash = cfg.AvatarHash
		}
	}
	if localAvHash == "none" && len(avatarInv) > 0 {
		localAvHash = avatarInv[0].Hash
	}

	activeServer := strings.TrimSpace(*serverAddr)
	if activeServer == "" && cfg.LastServer != "" {
		activeServer = cfg.LastServer
	}

	connectServer := func(addrStr string) (*WorldManifest, string, string, string) {
		addrStr = normalizeServerAddr(addrStr)
		if addrStr == "" {
			addrStr = "127.0.0.1:7777"
		}
		hostOnly := serverHostOnly(addrStr)
		m, envPath, err := fetchManifestAndEnv("http://"+addrStr, cacheDir)
		if err != nil {
			log.Printf("Using fallback local plaza (%v)", err)
			fb := buildBoxGLB(32.0, 0.25, 32.0)
			envPath = filepath.Join(cacheDir, "fallback.glb")
			_ = os.WriteFile(envPath, fb, 0644)
			m = &WorldManifest{}
			m.World.Title = "Rektor87 Offline Plaza"
			m.World.Spawn = []float32{0, 2, 10}
		}
		return m, envPath, "ws://" + addrStr + "/", hostOnly
	}

	manifest, envGLBPath, wsURL, hostOnly := connectServer(activeServer)
	cfg.LastServer = activeServer
	saveClientSettings(settingsPath, cfg)

	ns := &NetState{
		peers: make(map[string]*RemotePeer), props: make(map[string]*WorldProp),
		requested: make(map[string]bool), assemblies: make(map[string]*AssetAssembler),
		nick: nick, blockedPeers: make(map[string]bool), localPub: kp.PubHex(),
		localAvHash: localAvHash, localAssets: localAssets, cacheDir: cacheDir,
		itemsDir: itemsDir, avatarsDir: avatarsDir, maxAssetB: 24 * 1024 * 1024,
		outgoingXfers: make(map[string]*OutgoingTransfer), pendingRecvFiles: make(map[string]*PendingIncomingFile),
	}

	for k, v := range cfg.IgnoredPeers {
		if v && isValidHex64(k) {
			ns.blockedPeers[strings.ToLower(k)] = true
		}
	}

	var sessionCancel context.CancelFunc
	startSession := func(wURL, hOnly string) {
		ns.resetSession()
		if sessionCancel != nil {
			sessionCancel()
		}
		ctx, cancel := context.WithCancel(context.Background())
		sessionCancel = cancel
		ns.relayCancel = cancel
		go runServerSession(ctx, wURL, hOnly, kp, ns)
	}
	startSession(wsURL, hostOnly)

	ambientRadio := &AmbientRadioPlayer{vol: cfg.AmbientVol}
	defer ambientRadio.Stop()
	if strings.TrimSpace(manifest.Audio.StreamURL) != "" {
		ambientRadio.Start(manifest.Audio.StreamURL, cfg.AmbientVol)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	var sigExit atomic.Bool
	go func() {
		if _, ok := <-sigCh; ok {
			sigExit.Store(true)
			ns.resetSession()
		}
	}()

	rl.SetConfigFlags(rl.FlagWindowResizable | rl.FlagMsaa4xHint)
	rl.InitWindow(1280, 720, "rektor87 - "+manifest.World.Title)
	defer rl.CloseWindow()

	uiFont, hasUIFont = loadBestUIFont(baseDir)
	if hasUIFont {
		defer rl.UnloadFont(uiFont)
	}
	rl.SetTargetFPS(60)
	rl.SetExitKey(0)
	rl.DisableCursor()

	rl.InitAudioDevice()
	defer rl.CloseAudioDevice()
	rl.SetAudioStreamBufferSizeDefault(1024)
	voiceStream := rl.LoadAudioStream(16000, 16, 2)
	rl.PlayAudioStream(voiceStream)
	defer rl.UnloadAudioStream(voiceStream)

	sfx := newSFXBank()
	worldSounds := newWorldSoundBank()
	defer sfx.Close()

	var pttMu sync.Mutex
	pttActive := false
	micCtx, micCancel := context.WithCancel(context.Background())
	defer micCancel()
	if !*noMic {
		startMicCapture(micCtx, ns, &pttActive, &pttMu)
	}

	fogShader, viewPosLoc, viewDirLoc, horrorLoc := buildFogShader()
	defaultShader := rl.LoadShader("", "")
	defer func() {
		if fogShader.ID > 0 {
			rl.UnloadShader(fogShader)
		}
	}()

	setModelFog := func(m rl.Model, enable bool) {
		if m.MeshCount <= 0 || m.MaterialCount <= 0 || m.Materials == nil {
			return
		}
		mats := unsafe.Slice(m.Materials, m.MaterialCount)
		for i := range mats {
			if enable && fogShader.ID > 0 {
				mats[i].Shader = fogShader
			} else if defaultShader.ID > 0 {
				mats[i].Shader = defaultShader
			}
		}
	}

	worldModel, worldAnims := loadModelWithAnims(envGLBPath, fogShader, cfg.EnableFog || cfg.HorrorMode)
	var luaScriptPath string
	var luaScriptMod time.Time
	var lastLuaCheck time.Time
	loadWorldLua := func(envP string) *LuaWorldEnv {
		luaP := strings.TrimSuffix(envP, filepath.Ext(envP)) + ".lua"
		luaScriptPath = luaP
		if st, err := os.Stat(luaP); err == nil {
			luaScriptMod = st.ModTime()
		} else {
			luaScriptMod = time.Time{}
		}
		if lb, err := os.ReadFile(luaP); err == nil {
			return newLuaWorldEnv(string(lb), ns.addChat)
		}
		return nil
	}
	var luaEnv *LuaWorldEnv
	luaEnv = loadWorldLua(envGLBPath)
	defer func() {
		if luaEnv != nil {
			luaEnv.Close()
		}
	}()
	invPreviewRT := rl.LoadRenderTexture(260, 260)
	defer rl.UnloadRenderTexture(invPreviewRT)

	models := make(map[string]rl.Model)
	anims := make(map[string]*ModelAnimSet)
	metrics := make(map[string]ModelMetrics)
	for _, it := range propInv {
		m, a := loadModelWithAnims(filepath.Join(cacheDir, it.Hash+".glb"), fogShader, cfg.EnableFog)
		models[it.Hash] = m
		if a != nil {
			anims[it.Hash] = a
		}
	}
	for _, it := range avatarInv {
		if _, ok := models[it.Hash]; !ok {
			m, a := loadModelWithAnims(filepath.Join(cacheDir, it.Hash+".glb"), fogShader, cfg.EnableFog)
			models[it.Hash] = m
			if a != nil {
				anims[it.Hash] = a
			}
		}
	}
	populateInventoryBounds(propInv, models)
	populateInventoryBounds(avatarInv, models)
	defer func() {
		if worldAnims != nil && len(worldAnims.Anims) > 0 {
			rl.UnloadModelAnimations(worldAnims.Anims)
		}
		rl.UnloadModel(worldModel)
		for h, m := range models {
			if a, ok := anims[h]; ok && len(a.Anims) > 0 {
				rl.UnloadModelAnimations(a.Anims)
			}
			rl.UnloadModel(m)
		}
	}()

	rawSpawn := rl.NewVector3(0, 2.0, 10.0)
	if len(manifest.World.Spawn) == 3 {
		rawSpawn = rl.NewVector3(manifest.World.Spawn[0], manifest.World.Spawn[1], manifest.World.Spawn[2])
	}
	spawn := safeSpawnPosition(worldModel, rawSpawn)
	headPos := spawn
	cam := rl.Camera3D{
		Position: headPos, Target: rl.NewVector3(headPos.X, headPos.Y, headPos.Z-1.0),
		Up: rl.NewVector3(0, 1, 0), Fovy: cfg.FOV, Projection: rl.CameraPerspective,
	}

	walkMode, thirdPerson, grounded := true, false, false
	thirdPersonDist := float32(3.6)
	velY := float32(0)
	ghostActive, snapToGrid := false, false
	invOpen, settingsOpen, peersOpen, helpOpen, serverModalOpen, chatMode := false, false, false, false, false, false
	welcomeOpen := isFirstRun
	invTab := "prop"
	invCursor, settingsCursor, peerCursor, propIdx := 0, 0, 0, 0
	transferModalOpen, transferAllowResale, transferPeerCursor := false, false, 0
	ghostYawOff, ghostPitchOff, ghostRollOff, ghostYOff, ghostScale := float32(0), float32(0), float32(0), float32(0), float32(1.0)
	ghostText := ""
	ghostAnimClip, localManualClip, localActiveClip := 0, -1, 0
	var ghostSurfNormal rl.Vector3
	hasGhostSurfNormal := false
	activePinName := ""
	lastBeaconPingAt := 0.0
	emoteName := ""
	emoteUntil := 0.0
	showRangeRing := false
	stalkerPos := rl.NewVector3(0, -100, 0)
	stalkerVisible := false
	stalkerNextSpawn := rl.GetTime() + 6.0
	glitchRealmActive := false
	glitchRealmUntil := 0.0
	glitchReturnPos := rl.NewVector3(0, 2.0, 10.0)
	type propTransformSnapshot struct {
		PropID   string
		Pos      rl.Vector3
		Yaw      float32
		Pitch    float32
		Roll     float32
		Scale    float32
		AnimClip int
	}
	var moveUndoStack []propTransformSnapshot
	var moveRedoStack []propTransformSnapshot
	sessionPropsPlaced := 0
	sessionPropsMoved := 0
	sessionServerHops := 0
	sessionStartedAt := time.Now()
	type copiedPropSpec struct {
		Hash     string
		Text     string
		Yaw      float32
		Pitch    float32
		Roll     float32
		Scale    float32
		AnimClip int
	}
	var copiedProp *copiedPropSpec
	invScrollOffset := 0
	var ownedProps []string
	editPropID := ""
	portalDwellURL := ""
	portalDwellName := ""
	portalDwellSec := float32(0)
	var dirMu sync.RWMutex
	var dirLoading atomic.Bool
	var dirWorlds []DirectoryEntry
	dirCursor := 0
	hopToServer := func(targetAddr string) {
		targetAddr = strings.TrimSpace(targetAddr)
		if targetAddr == "" {
			return
		}
		sessionServerHops++
		ns.addChat("[PORTAL]: Connecting to " + targetAddr + " ...")
		m, envP, wU, hO := connectServer(targetAddr)
		if worldAnims != nil && len(worldAnims.Anims) > 0 {
			rl.UnloadModelAnimations(worldAnims.Anims)
		}
		rl.UnloadModel(worldModel)
		manifest = m
		activeServer = targetAddr
		cfg.LastServer = activeServer
		saveClientSettings(settingsPath, cfg)
		worldModel, worldAnims = loadModelWithAnims(envP, fogShader, cfg.EnableFog || cfg.HorrorMode)
		if luaEnv != nil {
			luaEnv.Close()
		}
		luaEnv = loadWorldLua(envP)
		rl.SetWindowTitle("rektor87 - " + manifest.World.Title)
		rawSp := rl.NewVector3(0, 2.0, 10.0)
		if len(manifest.World.Spawn) == 3 {
			rawSp = rl.NewVector3(manifest.World.Spawn[0], manifest.World.Spawn[1], manifest.World.Spawn[2])
		}
		spawn = safeSpawnPosition(worldModel, rawSp)
		velY = 0
		ghostActive = false
		editPropID = ""
		portalDwellURL = ""
		portalDwellSec = 0
		glitchRealmActive = false
		stalkerVisible = false
		ownedProps = nil
		localManualClip = -1
		headPos = spawn
		cam.Position = spawn
		cam.Target = rl.NewVector3(spawn.X, spawn.Y, spawn.Z-1.0)
		startSession(wU, hO)
		ambientRadio.Stop()
		if strings.TrimSpace(manifest.Audio.StreamURL) != "" {
			ambientRadio.Start(manifest.Audio.StreamURL, cfg.AmbientVol)
		}
	}

	chatInput, serverInput := "", activeServer
	var chatHistory []string
	chatHistIdx := -1
	cursorLocked := true
	lastSync, lastPrune, lastActivity := time.Now(), time.Now(), time.Now()
	isAFK := false
	var pendingDrop *PendingDrop

	type dialogPickResult struct {
		path, kind string
	}
	pickedGLBCh := make(chan dialogPickResult, 2)
	var dialogBusy atomic.Bool
	launchPicker := func(title, kind string) {
		if !dialogBusy.CompareAndSwap(false, true) {
			return
		}
		ns.addChat("[UPLOAD]: Opening file picker (or drag & drop a .glb onto the window)...")
		go func() {
			defer dialogBusy.Store(false)
			pickedGLBCh <- dialogPickResult{path: pickLocalGLBFileDialog(title), kind: kind}
		}()
	}

	installGLB := func(fileName, h string, b []byte, kind string, lic *AssetLicense) {
		safeName := sanitizeFileName(fileName)
		if kind == "avatar" {
			destP := filepath.Join(avatarsDir, safeName)
			_ = os.WriteFile(destP, b, 0644)
			cachedP := filepath.Join(cacheDir, h+".glb")
			_ = os.WriteFile(cachedP, b, 0644)
			if lic != nil {
				_ = saveAssetLicense(licensePathForGLB(destP), lic)
			}
			if _, ok := models[h]; !ok {
				m, a := loadModelWithAnims(cachedP, fogShader, cfg.EnableFog)
				models[h] = m
				if a != nil {
					anims[h] = a
				}
			}
			ns.mu.Lock()
			ns.localAvHash = h
			ns.localAssets[h] = b
			ns.mu.Unlock()
			localAvHash = h
			cfg.AvatarHash = h
			saveClientSettings(settingsPath, cfg)
			avatarInv, propInv = rescanAllInventories(avatarsDir, itemsDir, cacheDir, kp.PubHex(), localAssets, models)
			ns.addChat("[AVATAR]: Equipped & saved " + safeName)
			return
		}
		destP := filepath.Join(itemsDir, safeName)
		_ = os.WriteFile(destP, b, 0644)
		cachedP := filepath.Join(cacheDir, h+".glb")
		_ = os.WriteFile(cachedP, b, 0644)
		if lic != nil {
			_ = saveAssetLicense(licensePathForGLB(destP), lic)
		}
		ns.mu.Lock()
		ns.localAssets[h] = b
		ns.mu.Unlock()
		if _, ok := models[h]; !ok {
			m, a := loadModelWithAnims(cachedP, fogShader, cfg.EnableFog)
			models[h] = m
			if a != nil {
				anims[h] = a
			}
		}
		avatarInv, propInv = rescanAllInventories(avatarsDir, itemsDir, cacheDir, kp.PubHex(), localAssets, models)
		for i, it := range propInv {
			if it.Hash == h {
				propIdx = i
				break
			}
		}
		ghostActive = true
		ns.addChat("[PROP]: Added " + safeName + " & armed Build Mode ([P] to place)")
	}

	importLocalGLB := func(fpath, autoKind string) {
		fpath = strings.TrimSpace(strings.Trim(fpath, `"'`))
		if fpath == "" || !strings.HasSuffix(strings.ToLower(fpath), ".glb") {
			return
		}
		b, err := os.ReadFile(fpath)
		if err != nil || validateGLB(b, 24*1024*1024) != nil {
			ns.addChat("[UPLOAD ERR]: Invalid or oversized .glb file")
			return
		}
		h := fileSHA256(b)
		var lic *AssetLicense
		if l, err := loadAssetLicense(licensePathForGLB(fpath)); err == nil && l.Verify(h, kp.PubHex()) == nil {
			lic = l
		}
		safeName := sanitizeFileName(filepath.Base(fpath))
		if autoKind == "avatar" || autoKind == "prop" {
			installGLB(safeName, h, b, autoKind, lic)
			return
		}
		pendingDrop = &PendingDrop{FileName: safeName, Hash: h, Bytes: b}
	}

	for !rl.WindowShouldClose() && !sigExit.Load() {
		sw, sh := int32(rl.GetScreenWidth()), int32(rl.GetScreenHeight())
		dt := float32(rl.GetFrameTime())
		if dt > 0.1 {
			dt = 0.1
		}

		md := rl.GetMouseDelta()
		if rl.GetKeyPressed() != 0 || rl.GetCharPressed() != 0 || rl.IsMouseButtonPressed(rl.MouseButtonLeft) || md.X != 0 || md.Y != 0 {
			lastActivity = time.Now()
			if isAFK {
				isAFK = false
			}
		} else if !isAFK && time.Since(lastActivity) >= 3*time.Minute {
			isAFK = true
		}

		if time.Since(lastPrune) >= 10*time.Second {
			lastPrune = time.Now()
			ns.pruneStale()
		}

		select {
		case res := <-pickedGLBCh:
			if res.path != "" {
				importLocalGLB(res.path, res.kind)
			}
		default:
		}

		if rl.IsFileDropped() {
			for _, fp := range rl.LoadDroppedFiles() {
				autoK := ""
				if invOpen {
					autoK = invTab
				}
				importLocalGLB(fp, autoK)
				break
			}
			rl.UnloadDroppedFiles()
		}

		curFwd := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
		curYawDeg := float32(math.Atan2(float64(curFwd.X), float64(curFwd.Z)) * (180.0 / math.Pi))
		ns.mu.Lock()
		ready := append([]string(nil), ns.readyModels...)
		ns.readyModels = nil
		ns.localPos = headPos
		ns.localYaw = curYawDeg
		hasIncomingOffer := len(ns.incomingXfers) > 0
		needInvRescan := ns.invDirty
		ns.invDirty = false
		if len(ns.liveSpawn) == 3 {
			spawn = rl.NewVector3(ns.liveSpawn[0], ns.liveSpawn[1], ns.liveSpawn[2])
			ns.liveSpawn = nil
		}
		if ns.portalsUpdated {
			manifest.Portals = ns.livePortals
			ns.portalsUpdated = false
		}
		doWorldReload := ns.worldReloaded
		ns.worldReloaded = false
		luaChats := append([][2]string(nil), ns.luaChatEvents...)
		ns.luaChatEvents = nil
		luaInteracts := append([][2]string(nil), ns.luaInteractEvs...)
		ns.luaInteractEvs = nil
		if ns.radioUpdated {
			if ns.liveRadioURL == "" {
				ambientRadio.Stop()
			} else {
				ambientRadio.Start(ns.liveRadioURL, cfg.AmbientVol)
			}
			ns.radioUpdated = false
		}
		doHorrorSync := ns.horrorUpdated
		srvHorror := ns.serverHorrorActive
		ns.horrorUpdated = false
		doMentionPing := ns.mentionAlert
		ns.mentionAlert = false
		alpha := float32(math.Min(1.0, float64(dt)*14.0))
		for _, p := range ns.peers {
			if p.HasPos {
				p.Pos.X += (p.TargetPos.X - p.Pos.X) * alpha
				p.Pos.Y += (p.TargetPos.Y - p.Pos.Y) * alpha
				p.Pos.Z += (p.TargetPos.Z - p.Pos.Z) * alpha
				p.Yaw = lerpAngleDeg(p.Yaw, p.TargetYaw, alpha)
			}
		}
		ns.mu.Unlock()

		if doMentionPing {
			sfx.Play(sfx.interactSnd, cfg.AmbientVol)
		}
		if doWorldReload {
			ns.addChat("[SYS]: Server updated world environment - reloading...")
			hopToServer(activeServer)
		}
		if doHorrorSync {
			cfg.HorrorMode = srvHorror
			saveClientSettings(settingsPath, cfg)
			useSh := cfg.EnableFog || cfg.HorrorMode
			setModelFog(worldModel, useSh)
			for _, m := range models {
				setModelFog(m, useSh)
			}
			if cfg.HorrorMode {
				stalkerVisible = false
				stalkerNextSpawn = rl.GetTime() + 4.0
				ns.addChatColor("[HORROR]: Server horror mode active (00:00-03:00).", rl.NewColor(235, 55, 75, 255))
				sfx.Play(sfx.horrorSting, cfg.AmbientVol)
			} else {
				stalkerVisible = false
				glitchRealmActive = false
				ns.addChat("[HORROR]: Server horror mode inactive.")
			}
		}
		for _, ev := range luaChats {
			if ev[0] == "__PLACEMENT__" {
				manifest.Rules.PlacementMode = ev[1]
				continue
			}
			if luaEnv != nil {
				luaEnv.OnChat(ev[0], ev[1])
			}
		}
		for _, iev := range luaInteracts {
			sfx.Play(sfx.interactSnd, cfg.AmbientVol*0.7)
			if luaEnv != nil {
				luaEnv.OnInteract(iev[0], iev[1])
			}
		}

		if needInvRescan {
			avatarInv, propInv = rescanAllInventories(avatarsDir, itemsDir, cacheDir, kp.PubHex(), localAssets, models)
		}

		for _, h := range ready {
			if _, ok := models[h]; !ok {
				m, a := loadModelWithAnims(filepath.Join(cacheDir, h+".glb"), fogShader, cfg.EnableFog || cfg.HorrorMode)
				setModelFog(m, cfg.EnableFog || cfg.HorrorMode)
				models[h] = m
				if a != nil {
					anims[h] = a
				}
			}
		}

		nowSec := rl.GetTime()
		for _, aSet := range anims {
			if len(aSet.Anims) > 0 {
				elapsed := nowSec - aSet.LastUpdate
				if elapsed > 0.1 {
					elapsed = 0.1
				}
				aSet.LastUpdate = nowSec
				aSet.FrameFloat += elapsed * 30.0
				if aSet.FrameFloat >= 1000000.0 {
					aSet.FrameFloat = math.Mod(aSet.FrameFloat, 1000000.0)
				}
				aSet.Frame = int32(math.Floor(aSet.FrameFloat))
			}
		}
		if emoteName != "" && nowSec >= emoteUntil {
			emoteName = ""
		}
		if aSet, ok := anims[localAvHash]; ok && len(aSet.Anims) > 0 {
			if emoteName != "" {
				clipWant := 0
				switch emoteName {
				case "wave":
					clipWant = 1 % len(aSet.Anims)
				case "dance":
					clipWant = 2 % len(aSet.Anims)
				default:
					clipWant = 0
				}
				localActiveClip = clipWant
			} else if localManualClip >= 0 && localManualClip < len(aSet.Anims) {
				localActiveClip = localManualClip
			} else {
				moving := rl.IsKeyDown(rl.KeyW) || rl.IsKeyDown(rl.KeyA) || rl.IsKeyDown(rl.KeyS) || rl.IsKeyDown(rl.KeyD)
				if !moving || len(aSet.Anims) == 1 {
					localActiveClip = 0
				} else if rl.IsKeyDown(rl.KeyLeftShift) && len(aSet.Anims) >= 3 {
					localActiveClip = 2
				} else {
					localActiveClip = 1
				}
			}
		}

		if rl.IsAudioStreamProcessed(voiceStream) {
			ns.mu.Lock()
			var samples []float32
			if len(ns.voiceQueue) > 0 {
				samples = ns.voiceQueue[0]
				ns.voiceQueue = ns.voiceQueue[1:]
			}
			ns.mu.Unlock()
			if len(samples) > 0 {
				for i := range samples {
					samples[i] = clampFloat32(samples[i]*cfg.VoiceVolume, -1.0, 1.0)
				}
				rl.UpdateAudioStream(voiceStream, samples)
			}
		}

		anyOverlay := chatMode || invOpen || settingsOpen || peersOpen || helpOpen || welcomeOpen || serverModalOpen || hasIncomingOffer || pendingDrop != nil
		if anyOverlay && cursorLocked {
			rl.EnableCursor()
			cursorLocked = false
		}

		forward := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
		ghostPos := rl.Vector3Add(headPos, rl.Vector3Scale(forward, 3.2))
		ghostPos.Y = (headPos.Y - 1.65) + ghostYOff
		if ghostActive {
			buildRay := rl.NewRay(cam.Position, forward)
			bestSurfDist := float32(10.0)
			surfFound := false
			var surfPt, surfNorm rl.Vector3
			for i := int32(0); i < worldModel.MeshCount; i++ {
				hit := rl.GetRayCollisionMesh(buildRay, worldModel.GetMeshes()[i], worldModel.Transform)
				if hit.Hit && hit.Distance >= 0.8 && hit.Distance < bestSurfDist {
					bestSurfDist = hit.Distance
					surfPt = hit.Point
					surfNorm = hit.Normal
					surfFound = true
				}
			}
			ns.mu.RLock()
			for _, pr := range ns.props {
				if pr.PropID == editPropID {
					continue
				}
				rad := float32(0.5) * clampFloat32(pr.Scale, 0.25, 25.0)
				box := rl.NewBoundingBox(rl.NewVector3(pr.Pos.X-rad, pr.Pos.Y, pr.Pos.Z-rad), rl.NewVector3(pr.Pos.X+rad, pr.Pos.Y+rad*2.0, pr.Pos.Z+rad))
				if hit := rl.GetRayCollisionBox(buildRay, box); hit.Hit && hit.Distance >= 0.8 && hit.Distance < bestSurfDist {
					bestSurfDist = hit.Distance
					surfPt = hit.Point
					surfNorm = hit.Normal
					surfFound = true
				}
			}
			ns.mu.RUnlock()
			if surfFound {
				ghostPos = rl.NewVector3(surfPt.X, surfPt.Y+ghostYOff, surfPt.Z)
				ghostSurfNormal = surfNorm
				hasGhostSurfNormal = true
			} else {
				hasGhostSurfNormal = false
			}
		}
		ghostYaw := float32(math.Atan2(float64(forward.X), float64(forward.Z))*(180.0/math.Pi)) + ghostYawOff
		if snapToGrid {
			ghostPos.X = float32(math.Round(float64(ghostPos.X)))
			ghostPos.Y = float32(math.Round(float64(ghostPos.Y)*2.0) / 2.0)
			ghostPos.Z = float32(math.Round(float64(ghostPos.Z)))
			ghostYaw = float32(math.Round(float64(ghostYaw)/45.0) * 45.0)
		}

		var lookedAt *RayTarget
		if !anyOverlay && !ghostActive {
			lookRay := rl.NewRay(cam.Position, forward)
			bestDist := float32(8.0)
			ns.mu.RLock()
			for _, pr := range ns.props {
				rad := float32(0.55) * clampFloat32(pr.Scale, 0.25, 25.0)
				box := rl.NewBoundingBox(rl.NewVector3(pr.Pos.X-rad, pr.Pos.Y, pr.Pos.Z-rad), rl.NewVector3(pr.Pos.X+rad, pr.Pos.Y+rad*2.0, pr.Pos.Z+rad))
				if hit := rl.GetRayCollisionBox(lookRay, box); hit.Hit && hit.Distance < bestDist {
					bestDist = hit.Distance
					canDel := strings.EqualFold(pr.Owner, kp.PubHex())
					hShort := pr.Hash
					if len(hShort) > 8 {
						hShort = hShort[:8]
					}
					sub := fmt.Sprintf("[E] Interact  |  #%s %.2fx", hShort, pr.Scale)
					if canDel {
						sub += "  |  [M] Move  |  [C] Clone  |  [Del] Del"
					}
					lbl := "Prop " + pr.PropID[:minInt(6, len(pr.PropID))]
					if strings.TrimSpace(pr.Text) != "" {
						lbl = pr.Text
					}
					lookedAt = &RayTarget{Kind: "prop", ID: pr.PropID, PropHash: pr.Hash, Label: lbl, SubLabel: sub, CanDelete: canDel, Box: box}
				}
			}
			for _, peer := range ns.peers {
				if time.Since(peer.LastSeen) > 10*time.Second || ns.blockedPeers[peer.PubKey] {
					continue
				}
				box := rl.NewBoundingBox(rl.NewVector3(peer.Pos.X-0.45, peer.Pos.Y-1.65, peer.Pos.Z-0.45), rl.NewVector3(peer.Pos.X+0.45, peer.Pos.Y+0.35, peer.Pos.Z+0.45))
				if hit := rl.GetRayCollisionBox(lookRay, box); hit.Hit && hit.Distance < bestDist {
					bestDist = hit.Distance
					lookedAt = &RayTarget{Kind: "peer", ID: peer.PubKey, Label: formatPeerTag(peer.Nick, peer.PubKey), SubLabel: "[E] Offer Item Transfer", Box: box}
				}
			}
			ns.mu.RUnlock()
		}

		if pendingDrop != nil {
			if rl.IsKeyPressed(rl.KeyOne) {
				installGLB(pendingDrop.FileName, pendingDrop.Hash, pendingDrop.Bytes, "avatar", nil)
				pendingDrop = nil
			} else if rl.IsKeyPressed(rl.KeyTwo) {
				installGLB(pendingDrop.FileName, pendingDrop.Hash, pendingDrop.Bytes, "prop", nil)
				pendingDrop = nil
			} else if rl.IsKeyPressed(rl.KeyEscape) {
				pendingDrop = nil
			}
		} else if hasIncomingOffer {
			ns.mu.Lock()
			var offer *IncomingTransfer
			if len(ns.incomingXfers) > 0 {
				offer = ns.incomingXfers[0]
			}
			ns.mu.Unlock()
			if offer != nil && rl.IsKeyPressed(rl.KeyY) {
				hLower := strings.ToLower(offer.Hash)
				ns.mu.Lock()
				if len(ns.incomingXfers) > 0 {
					ns.incomingXfers = ns.incomingXfers[1:]
				}
				cachedBytes, alreadyCached := ns.localAssets[hLower]
				if !alreadyCached {
					if bDisk, err := os.ReadFile(filepath.Join(ns.cacheDir, hLower+".glb")); err == nil && strings.EqualFold(fileSHA256(bDisk), hLower) {
						cachedBytes = bDisk
						ns.localAssets[hLower] = bDisk
						alreadyCached = true
					}
				}
				if alreadyCached && (offer.License == nil || offer.License.Verify(hLower, kp.PubHex()) == nil) {
					destDir := ns.itemsDir
					if offer.AssetKind == "avatar" {
						destDir = ns.avatarsDir
					}
					safeName := sanitizeFileName(offer.FileName)
					if !strings.HasSuffix(strings.ToLower(safeName), ".glb") {
						safeName = hLower[:12] + ".glb"
					}
					destGLB := filepath.Join(destDir, safeName)
					_ = os.WriteFile(destGLB, cachedBytes, 0644)
					if offer.License != nil {
						_ = saveAssetLicense(licensePathForGLB(destGLB), offer.License)
					}
					ns.invDirty = true
					ns.mu.Unlock()
					sendTransferWhisper(ns, offer.FromPub, TransferWhisperPayload{Action: "ACCEPT", TransferID: offer.TransferID, Hash: hLower})
					if strings.HasPrefix(offer.TransferID, "npc_") {
						ns.sendJSON(WireMsg{Type: "TRADE_ACCEPT", TargetPub: offer.FromPub, TradeID: offer.TransferID, Hash: hLower})
					}
					ns.addChat(fmt.Sprintf("[TRANSFER]: Accepted & installed %s + signed license!", safeName))
					sfx.Play(sfx.tradeSound, cfg.AmbientVol)
				} else {
					ns.pendingRecvFiles[hLower] = &PendingIncomingFile{FileName: offer.FileName, AssetKind: offer.AssetKind, License: offer.License, FromPub: offer.FromPub}
					ns.mu.Unlock()
					sendTransferWhisper(ns, offer.FromPub, TransferWhisperPayload{Action: "ACCEPT", TransferID: offer.TransferID, Hash: hLower})
					if strings.HasPrefix(offer.TransferID, "npc_") {
						ns.sendJSON(WireMsg{Type: "TRADE_ACCEPT", TargetPub: offer.FromPub, TradeID: offer.TransferID, Hash: hLower})
					}
					ns.sendJSON(WireMsg{Type: "REQ_ASSET", TargetPub: offer.FromPub, Hash: hLower})
					ns.addChat("[TRANSFER]: Accepted offer - downloading " + offer.FileName + "...")
				}
				transferModalOpen = false
				if len(ns.incomingXfers) == 0 {
					rl.DisableCursor()
					cursorLocked = true
				}
			} else if offer != nil && (rl.IsKeyPressed(rl.KeyN) || rl.IsKeyPressed(rl.KeyEscape)) {
				ns.mu.Lock()
				if len(ns.incomingXfers) > 0 {
					ns.incomingXfers = ns.incomingXfers[1:]
				}
				ns.mu.Unlock()
				sendTransferWhisper(ns, offer.FromPub, TransferWhisperPayload{Action: "DECLINE", TransferID: offer.TransferID, Hash: offer.Hash})
				transferModalOpen = false
				if len(ns.incomingXfers) == 0 {
					rl.DisableCursor()
					cursorLocked = true
				}
			}
		} else if welcomeOpen {
			if rl.IsKeyPressed(rl.KeyEnter) || rl.IsKeyPressed(rl.KeySpace) || rl.IsKeyPressed(rl.KeyEscape) {
				welcomeOpen = false
			}
		} else if serverModalOpen {
			dirMu.RLock()
			dirSnap := append([]DirectoryEntry(nil), dirWorlds...)
			dirMu.RUnlock()
			if len(dirSnap) > 0 {
				if rl.IsKeyPressed(rl.KeyDown) {
					dirCursor = (dirCursor + 1) % len(dirSnap)
					serverInput = dirSnap[dirCursor].WorldURL
				}
				if rl.IsKeyPressed(rl.KeyUp) {
					dirCursor = (dirCursor - 1 + len(dirSnap)) % len(dirSnap)
					serverInput = dirSnap[dirCursor].WorldURL
				}
			}
			if (rl.IsKeyDown(rl.KeyLeftControl) || rl.IsKeyDown(rl.KeyRightControl)) && rl.IsKeyPressed(rl.KeyC) && serverInput != "" {
				_ = setClipboardSafe(serverInput)
			}
			if (rl.IsKeyDown(rl.KeyLeftControl) || rl.IsKeyDown(rl.KeyRightControl)) && rl.IsKeyPressed(rl.KeyV) {
				serverInput += sanitizeText(getClipboardSafe(), 120)
			}
			for ch := rl.GetCharPressed(); ch > 0; ch = rl.GetCharPressed() {
				if ch >= 32 && ch <= 126 && len(serverInput) < 120 {
					serverInput += string(rune(ch))
				}
			}
			if (rl.IsKeyPressed(rl.KeyBackspace) || rl.IsKeyPressedRepeat(rl.KeyBackspace)) && len(serverInput) > 0 {
				serverInput = serverInput[:len(serverInput)-1]
			}
			if rl.IsKeyPressed(rl.KeyEnter) {
				serverModalOpen = false
				hopToServer(serverInput)
			} else if rl.IsKeyPressed(rl.KeyEscape) {
				serverModalOpen = false
			}
		} else if !chatMode {
			if rl.IsKeyPressed(rl.KeyF1) {
				helpOpen = !helpOpen
				invOpen, settingsOpen, peersOpen = false, false, false
			}
			if rl.IsKeyPressed(rl.KeyF2) {
				settingsOpen = !settingsOpen
				invOpen, helpOpen, peersOpen = false, false, false
			}
			if rl.IsKeyPressed(rl.KeyF3) {
				peersOpen = !peersOpen
				invOpen, helpOpen, settingsOpen = false, false, false
			}
			if rl.IsKeyPressed(rl.KeyF5) {
				avatarInv, propInv = rescanAllInventories(avatarsDir, itemsDir, cacheDir, kp.PubHex(), localAssets, models)
				reloadInventoryModels(avatarInv, cacheDir, models, anims, metrics, fogShader, cfg.EnableFog || cfg.HorrorMode)
				reloadInventoryModels(propInv, cacheDir, models, anims, metrics, fogShader, cfg.EnableFog || cfg.HorrorMode)
				ns.addChat(fmt.Sprintf("[SYS]: Reloaded %d avatars & %d props from disk", len(avatarInv), len(propInv)))
			}
			if rl.IsKeyPressed(rl.KeyF12) {
				shot := fmt.Sprintf("rektor87_%s.png", time.Now().Format("20060102_150405"))
				rl.TakeScreenshot(filepath.Join(exportsDir, shot))
				ns.addChat("[SCREENSHOT]: Saved exports/" + shot)
			}
			if rl.IsKeyPressed(rl.KeyTab) {
				serverModalOpen = !serverModalOpen
				serverInput = activeServer
				dirCursor = 0
				invOpen, helpOpen, settingsOpen, peersOpen = false, false, false, false
				if serverModalOpen {
					// Bookmarks show instantly; the network sources fill in behind them.
					var initial []DirectoryEntry
					for _, bm := range cfg.Bookmarks {
						addrPart, titlePart, hasNote := strings.Cut(bm, "|")
						lbl := "Saved Bookmark"
						if hasNote && strings.TrimSpace(titlePart) != "" {
							lbl = strings.TrimSpace(titlePart)
						}
						if e, ok := cleanDirectoryEntry(DirectoryEntry{Title: lbl, WorldURL: addrPart, Saved: true}); ok {
							initial = append(initial, e)
						}
					}
					dirMu.Lock()
					dirWorlds = initial
					dirMu.Unlock()
					dirLoading.Store(true)
					go func(curSrv string, dirs []string, listURL string, bms []string) {
						combined := gatherDirectory(curSrv, dirs, listURL, bms)
						dirMu.Lock()
						dirWorlds = combined
						dirMu.Unlock()
						dirLoading.Store(false)
					}(activeServer, append([]string(nil), cfg.Directories...), resolveWorldListURL(cfg.WorldListURL), append([]string(nil), cfg.Bookmarks...))
				}
			}
			if rl.IsKeyPressed(rl.KeyI) {
				invOpen = !invOpen
				transferModalOpen = false
				helpOpen, settingsOpen, peersOpen = false, false, false
				if invOpen {
					avatarInv, propInv = rescanAllInventories(avatarsDir, itemsDir, cacheDir, kp.PubHex(), localAssets, models)
					invCursor = 0
					invScrollOffset = 0
				}
			}

			if helpOpen {
				if rl.IsKeyPressed(rl.KeyEscape) {
					helpOpen = false
				}
			} else if settingsOpen {
				if rl.IsKeyPressed(rl.KeyDown) || rl.IsKeyPressed(rl.KeyS) {
					settingsCursor = (settingsCursor + 1) % 13
				}
				if rl.IsKeyPressed(rl.KeyUp) || rl.IsKeyPressed(rl.KeyW) {
					settingsCursor = (settingsCursor + 12) % 13
				}
				left := rl.IsKeyPressed(rl.KeyLeft) || rl.IsKeyPressed(rl.KeyA)
				right := rl.IsKeyPressed(rl.KeyRight) || rl.IsKeyPressed(rl.KeyD) || rl.IsKeyPressed(rl.KeyEnter)
				if left || right {
					dir := float32(1)
					if left {
						dir = -1
					}
					switch settingsCursor {
					case 0:
						cfg.FOV = clampFloat32(cfg.FOV+dir*4.0, 50, 110)
						cam.Fovy = cfg.FOV
					case 1:
						cfg.MouseSens = clampFloat32(cfg.MouseSens+dir*0.0005, 0.0005, 0.015)
					case 2:
						cfg.VoiceVolume = clampFloat32(cfg.VoiceVolume+dir*0.1, 0, 2.0)
					case 3:
						cfg.AmbientVol = clampFloat32(cfg.AmbientVol+dir*0.1, 0, 1.0)
						if manifest.Audio.StreamURL != "" {
							ambientRadio.Start(manifest.Audio.StreamURL, cfg.AmbientVol)
						}
					case 4:
						cfg.AvatarScale = clampFloat32(cfg.AvatarScale+dir*0.1, 0.25, 4.0)
					case 5:
						cfg.ShowRadar = !cfg.ShowRadar
					case 6:
						cfg.ShowTags = !cfg.ShowTags
					case 7:
						cfg.ShowCross = !cfg.ShowCross
					case 8:
						cfg.EnableFog = !cfg.EnableFog
						setModelFog(worldModel, cfg.EnableFog || cfg.HorrorMode)
						for _, m := range models {
							setModelFog(m, cfg.EnableFog || cfg.HorrorMode)
						}
					case 9:
						cfg.PropCollision = !cfg.PropCollision
					case 10:
						cfg.HorrorMode = !cfg.HorrorMode
						if cfg.HorrorMode {
							setModelFog(worldModel, true)
							for _, m := range models {
								setModelFog(m, true)
							}
						} else {
							setModelFog(worldModel, cfg.EnableFog || cfg.HorrorMode)
							for _, m := range models {
								setModelFog(m, cfg.EnableFog || cfg.HorrorMode)
							}
						}
					case 11:
						themes := listAllHUDThemes(cfg)
						curIdx := 0
						for idxT, tn := range themes {
							if strings.EqualFold(tn, cfg.HUDTheme) {
								curIdx = idxT
								break
							}
						}
						stepT := 1
						if left {
							stepT = len(themes) - 1
						}
						cfg.HUDTheme = themes[(curIdx+stepT)%len(themes)]
						sfx.Play(sfx.keyClick, cfg.AmbientVol)
					case 12:
						skies := listAllSkyThemes(cfg)
						curS := 0
						for idxS, sn := range skies {
							if strings.EqualFold(sn, cfg.SkyTheme) {
								curS = idxS
								break
							}
						}
						stepS := 1
						if left {
							stepS = len(skies) - 1
						}
						cfg.SkyTheme = skies[(curS+stepS)%len(skies)]
						sfx.Play(sfx.keyClick, cfg.AmbientVol)
					}
					saveClientSettings(settingsPath, cfg)
				}
				if rl.IsKeyPressed(rl.KeyEscape) {
					settingsOpen = false
				}
			} else if peersOpen {
				ns.mu.RLock()
				var onlinePeers []*RemotePeer
				for _, p := range ns.peers {
					if time.Since(p.LastSeen) <= 15*time.Second {
						onlinePeers = append(onlinePeers, p)
					}
				}
				ns.mu.RUnlock()
				if len(onlinePeers) > 0 {
					if rl.IsKeyPressed(rl.KeyDown) || rl.IsKeyPressed(rl.KeyS) {
						peerCursor = (peerCursor + 1) % len(onlinePeers)
					}
					if rl.IsKeyPressed(rl.KeyUp) || rl.IsKeyPressed(rl.KeyW) {
						peerCursor = (peerCursor - 1 + len(onlinePeers)) % len(onlinePeers)
					}
					if rl.IsKeyPressed(rl.KeyB) {
						t := onlinePeers[peerCursor%len(onlinePeers)]
						ns.mu.Lock()
						if ns.blockedPeers[t.PubKey] {
							delete(ns.blockedPeers, t.PubKey)
						} else {
							ns.blockedPeers[t.PubKey] = true
						}
						ns.mu.Unlock()
					}
					if rl.IsKeyPressed(rl.KeyEnter) {
						t := onlinePeers[peerCursor%len(onlinePeers)]
						off := rl.Vector3Subtract(cam.Target, cam.Position)
						headPos = rl.NewVector3(t.Pos.X+1.5, t.Pos.Y, t.Pos.Z+1.5)
						cam.Position = headPos
						cam.Target = rl.Vector3Add(headPos, off)
						peersOpen = false
					}
				}
				if rl.IsKeyPressed(rl.KeyEscape) {
					peersOpen = false
				}
			} else if invOpen {
				activeList := propInv
				if invTab == "avatar" {
					activeList = avatarInv
				}
				if transferModalOpen {
					ns.mu.RLock()
					var onlinePeers []*RemotePeer
					for _, p := range ns.peers {
						if time.Since(p.LastSeen) <= 12*time.Second && !ns.blockedPeers[p.PubKey] {
							onlinePeers = append(onlinePeers, p)
						}
					}
					sort.Slice(onlinePeers, func(i, j int) bool { return onlinePeers[i].PubKey < onlinePeers[j].PubKey })
					ns.mu.RUnlock()
					if len(onlinePeers) > 0 {
						if rl.IsKeyPressed(rl.KeyDown) || rl.IsKeyPressed(rl.KeyS) {
							transferPeerCursor = (transferPeerCursor + 1) % len(onlinePeers)
						}
						if rl.IsKeyPressed(rl.KeyUp) || rl.IsKeyPressed(rl.KeyW) {
							transferPeerCursor = (transferPeerCursor - 1 + len(onlinePeers)) % len(onlinePeers)
						}
						if rl.IsKeyPressed(rl.KeyL) {
							transferAllowResale = !transferAllowResale
						}
						if rl.IsKeyPressed(rl.KeyEnter) && len(activeList) > 0 {
							chosen := activeList[invCursor%len(activeList)]
							if !chosen.CanSend || (chosen.IsCreator && cfg.CreatorLocks[strings.ToLower(chosen.Hash)]) || (chosen.License != nil && !chosen.IsCreator && !chosen.License.Transferable) {
								ns.addChat("[DRM]: Creator blocked transfer/resale on " + chosen.Name)
								transferModalOpen = false
								continue
							}
							rec := onlinePeers[transferPeerCursor%len(onlinePeers)]
							allowResale := transferAllowResale
							if chosen.License != nil && !strings.EqualFold(chosen.License.CreatorPub, kp.PubHex()) && !chosen.License.Transferable {
								allowResale = false
							}
							if lic, err := kp.MintAssetLicense(chosen.Hash, rec.PubKey, allowResale); err == nil {
								var tb [8]byte
								_, _ = rand.Read(tb[:])
								tid := "xfer_" + hex.EncodeToString(tb[:])
								ns.mu.Lock()
								ns.outgoingXfers[tid] = &OutgoingTransfer{TransferID: tid, TargetPub: rec.PubKey, AssetKind: chosen.Kind, FilePath: chosen.Path, FileName: chosen.Name, Hash: chosen.Hash, License: lic}
								ns.mu.Unlock()
								sendTransferWhisper(ns, rec.PubKey, TransferWhisperPayload{Action: "OFFER", TransferID: tid, AssetKind: chosen.Kind, FileName: chosen.Name, Hash: chosen.Hash, License: lic})
								ns.addChat("[TRANSFER]: Sent signed offer to " + formatPeerTag(rec.Nick, rec.PubKey))
								transferModalOpen = false
							}
						}
					}
					if rl.IsKeyPressed(rl.KeyEscape) {
						transferModalOpen = false
					}
				} else {
					if rl.IsKeyPressed(rl.KeyOne) {
						invTab, invCursor, invScrollOffset = "prop", 0, 0
						activeList = propInv
					} else if rl.IsKeyPressed(rl.KeyTwo) {
						invTab, invCursor, invScrollOffset = "avatar", 0, 0
						activeList = avatarInv
					} else if rl.IsKeyPressed(rl.KeyU) {
						launchPicker("Select .glb "+invTab+" to import", invTab)
					} else if rl.IsKeyPressed(rl.KeyO) {
						dir := itemsDir
						if invTab == "avatar" {
							dir = avatarsDir
						}
						openLocalFolderOS(dir)
					} else if rl.IsKeyPressed(rl.KeyR) && len(activeList) > 0 {
						if activeList[invCursor%len(activeList)].CanSend {
							transferModalOpen, transferPeerCursor = true, 0
						}
					}
					if len(activeList) > 0 {
						if rl.IsKeyPressed(rl.KeyDown) || rl.IsKeyPressed(rl.KeyS) {
							invCursor = (invCursor + 1) % len(activeList)
						}
						if rl.IsKeyPressed(rl.KeyUp) || rl.IsKeyPressed(rl.KeyW) {
							invCursor = (invCursor - 1 + len(activeList)) % len(activeList)
						}
						if invCursor < invScrollOffset {
							invScrollOffset = invCursor
						} else if invCursor >= invScrollOffset+9 {
							invScrollOffset = invCursor - 8
						}
						if rl.IsKeyPressed(rl.KeyD) {
							chosen := activeList[invCursor%len(activeList)]
							if chosen.Path != "" {
								_ = os.Remove(chosen.Path)
								_ = os.Remove(licensePathForGLB(chosen.Path))
							}
							delete(localAssets, chosen.Hash)
							if m, ok := models[chosen.Hash]; ok {
								if a, hasA := anims[chosen.Hash]; hasA && len(a.Anims) > 0 {
									rl.UnloadModelAnimations(a.Anims)
									delete(anims, chosen.Hash)
								}
								rl.UnloadModel(m)
								delete(models, chosen.Hash)
								delete(metrics, chosen.Hash)
							}
							avatarInv = scanInventoryFolder(avatarsDir, "avatar", cacheDir, kp.PubHex(), 24*1024*1024, localAssets)
							propInv = scanInventoryFolder(itemsDir, "prop", cacheDir, kp.PubHex(), 20*1024*1024, localAssets)
							populateInventoryBounds(avatarInv, models)
							populateInventoryBounds(propInv, models)
							if invTab == "avatar" && chosen.Hash == localAvHash {
								nextHash := "none"
								if len(avatarInv) > 0 {
									nextHash = avatarInv[0].Hash
								}
								localAvHash = nextHash
								cfg.AvatarHash = nextHash
								saveClientSettings(settingsPath, cfg)
								ns.mu.Lock()
								ns.localAvHash = nextHash
								ns.mu.Unlock()
							}
							if invCursor > 0 {
								invCursor--
							}
							ns.addChat("[INVENTORY]: Deleted " + chosen.Name)
						}
						if rl.IsKeyPressed(rl.KeyL) {
							chosen := activeList[invCursor%len(activeList)]
							if chosen.IsCreator {
								curLocked := cfg.CreatorLocks[strings.ToLower(chosen.Hash)]
								nextLocked := !curLocked
								cfg.CreatorLocks[strings.ToLower(chosen.Hash)] = nextLocked
								saveClientSettings(settingsPath, cfg)
								if nextLocked {
									ns.addChat("[DRM]: Locked resale/transfer for your item " + chosen.Name)
								} else {
									ns.addChat("[DRM]: Unlocked resale/transfer for your item " + chosen.Name)
								}
							} else {
								ns.addChat("[DRM]: Only the original creator can lock/unlock this item.")
							}
						}
						if rl.IsKeyPressed(rl.KeyX) {
							chosen := activeList[invCursor%len(activeList)]
							if setClipboardSafe(chosen.Hash) {
								ns.addChat("[INVENTORY]: Copied hash " + chosen.Hash[:16] + "... to clipboard")
							} else {
								ns.addChat("[INVENTORY]: Clipboard tool missing (xclip/wl-copy). Hash: " + chosen.Hash)
							}
						}
						if rl.IsKeyPressed(rl.KeyF) && chosenPathExists(activeList[invCursor%len(activeList)].Path) {
							chosen := activeList[invCursor%len(activeList)]
							if rawB, err := os.ReadFile(chosen.Path); err == nil {
								baseNoExt := strings.TrimSuffix(chosen.Name, filepath.Ext(chosen.Name))
								dupName := sanitizeFileName(fmt.Sprintf("%s_copy_%d.glb", baseNoExt, time.Now().Unix()%10000))
								destDir := filepath.Dir(chosen.Path)
								dupPath := filepath.Join(destDir, dupName)
								_ = os.WriteFile(dupPath, rawB, 0644)
								if chosen.License != nil {
									_ = saveAssetLicense(licensePathForGLB(dupPath), chosen.License)
								}
								avatarInv, propInv = rescanAllInventories(avatarsDir, itemsDir, cacheDir, kp.PubHex(), localAssets, models)
								ns.addChat("[INVENTORY]: Duplicated " + chosen.Name + " -> " + dupName)
							}
						}
						if rl.IsKeyPressed(rl.KeyEnter) {
							chosen := activeList[invCursor%len(activeList)]
							if invTab == "avatar" {
								if _, ok := models[chosen.Hash]; !ok {
									m, a := loadModelWithAnims(filepath.Join(cacheDir, chosen.Hash+".glb"), fogShader, cfg.EnableFog)
									models[chosen.Hash] = m
									if a != nil {
										anims[chosen.Hash] = a
									}
								}
								ns.mu.Lock()
								ns.localAvHash = chosen.Hash
								ns.mu.Unlock()
								localAvHash = chosen.Hash
								localManualClip = -1
								cfg.AvatarHash = chosen.Hash
								saveClientSettings(settingsPath, cfg)
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat("[AVATAR]: Equipped " + chosen.Name)
							} else {
								for idx, it := range propInv {
									if it.Hash == chosen.Hash && it.Path == chosen.Path {
										propIdx = idx
										break
									}
								}
								if _, ok := models[chosen.Hash]; !ok {
									m, a := loadModelWithAnims(filepath.Join(cacheDir, chosen.Hash+".glb"), fogShader, cfg.EnableFog)
									models[chosen.Hash] = m
									if a != nil {
										anims[chosen.Hash] = a
									}
								}
								ghostActive = true
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat("[PROP]: Armed " + chosen.Name + " ([P] to place)")
							}
							invOpen = false
						}
					}
					if rl.IsKeyPressed(rl.KeyEscape) {
						invOpen = false
					}
				}
			} else {
				if rl.IsKeyPressed(rl.KeyT) {
					chatMode = true
					chatHistIdx = len(chatHistory)
				} else if rl.IsKeyPressed(rl.KeySlash) {
					chatMode = true
					chatInput = "/"
					chatHistIdx = len(chatHistory)
				} else {
					if rl.IsKeyPressed(rl.KeyEscape) {
						if ghostActive {
							ghostActive = false
							editPropID = ""
						} else if cursorLocked {
							rl.EnableCursor()
							cursorLocked = false
						}
					} else if rl.IsMouseButtonPressed(rl.MouseButtonLeft) && !cursorLocked {
						rl.DisableCursor()
						cursorLocked = true
					}
					if rl.IsKeyPressed(rl.KeyF) {
						walkMode = !walkMode
						velY = 0
					}
					if rl.IsKeyPressed(rl.KeyC) && (lookedAt == nil || lookedAt.Kind != "prop" || !lookedAt.CanDelete) {
						thirdPerson = !thirdPerson
					}
					if thirdPerson {
						if w := rl.GetMouseWheelMove(); w != 0 {
							thirdPersonDist = clampFloat32(thirdPersonDist-w*0.45, 1.5, 9.0)
						}
					}
					if rl.IsKeyPressed(rl.KeyR) && !ghostActive {
						headPos = spawn
						cam.Position = spawn
						cam.Target = rl.NewVector3(spawn.X, spawn.Y, spawn.Z-1.0)
						velY = 0
					}
					if rl.IsKeyPressed(rl.KeyG) {
						ghostActive = !ghostActive
						if !ghostActive {
							editPropID = ""
						}
					}
					if rl.IsKeyPressed(rl.KeyB) {
						snapToGrid = !snapToGrid
					}
					if rl.IsKeyPressed(rl.KeyN) && !hasGhostSurfNormal && len(propInv) > 1 {
						propIdx = (propIdx + 1) % len(propInv)
					}
					if rl.IsKeyPressed(rl.KeyH) {
						cfg.ShowWaypoint = !cfg.ShowWaypoint
						saveClientSettings(settingsPath, cfg)
					}
					if rl.IsKeyPressed(rl.KeyM) && (lookedAt == nil || lookedAt.Kind != "prop" || !lookedAt.CanDelete) {
						ns.mu.Lock()
						ns.muted = !ns.muted
						nowMuted := ns.muted
						ns.mu.Unlock()
						if nowMuted {
							ns.addChat("[VOICE]: Incoming proximity voice muted ([M] to unmute)")
						} else {
							ns.addChat("[VOICE]: Incoming proximity voice unmuted")
						}
					}
					if rl.IsKeyPressed(rl.KeyU) {
						ambientRadio.mu.Lock()
						ambientRadio.muted = !ambientRadio.muted
						m := ambientRadio.muted
						ambientRadio.mu.Unlock()
						if m {
							ambientRadio.Stop()
							ns.addChat("[RADIO]: Ambient stream muted ([U] to unmute)")
						} else {
							if manifest.Audio.StreamURL != "" {
								ambientRadio.Start(manifest.Audio.StreamURL, cfg.AmbientVol)
							}
							ns.addChat("[RADIO]: Ambient stream unmuted")
						}
					}
					if lookedAt != nil {
						if lookedAt.Kind == "prop" {
							if lookedAt.CanDelete && rl.IsKeyPressed(rl.KeyDelete) {
								ns.mu.Lock()
								delete(ns.props, lookedAt.ID)
								ns.mu.Unlock()
								ns.sendJSON(WireMsg{Type: "PROP_REMOVE", PropID: lookedAt.ID})
							} else if lookedAt.CanDelete && (rl.IsKeyPressed(rl.KeyC) || rl.IsKeyPressed(rl.KeyM)) {
								isMove := rl.IsKeyPressed(rl.KeyM)
								ns.mu.RLock()
								src, ok := ns.props[lookedAt.ID]
								ns.mu.RUnlock()
								if ok {
									for idx, it := range propInv {
										if strings.EqualFold(it.Hash, src.Hash) {
											propIdx = idx
											break
										}
									}
									ghostScale, ghostPitchOff, ghostRollOff, ghostAnimClip, ghostText = src.Scale, src.Pitch, src.Roll, src.AnimClip, src.Text
									ghostActive = true
									if isMove {
										editPropID = src.PropID
										moveUndoStack = append(moveUndoStack, propTransformSnapshot{
											PropID: src.PropID, Pos: src.Pos, Yaw: src.Yaw, Pitch: src.Pitch, Roll: src.Roll, Scale: src.Scale, AnimClip: src.AnimClip,
										})
										if len(moveUndoStack) > 24 {
											moveUndoStack = moveUndoStack[len(moveUndoStack)-24:]
										}
										moveRedoStack = nil
										ns.addChat("[BUILD]: Moving prop " + src.PropID[:minInt(6, len(src.PropID))] + " - press [P] to commit or [Esc] to cancel")
									} else {
										editPropID = ""
									}
								}
							} else if rl.IsKeyPressed(rl.KeyE) {
								sfx.Play(sfx.interactSnd, cfg.AmbientVol)
								if luaEnv != nil {
									luaEnv.OnInteract(lookedAt.ID, formatPeerTag(nick, kp.PubHex()))
								}
								ns.sendJSON(WireMsg{Type: "PROP_INTERACT", PropID: lookedAt.ID})
								var animPropID string
								var animNextClip int
								var sendAnim bool
								ns.mu.Lock()
								if pr, ok := ns.props[lookedAt.ID]; ok {
									if aSet, hasA := anims[pr.Hash]; hasA && len(aSet.Anims) > 0 {
										pr.AnimClip = (pr.AnimClip + 1) % len(aSet.Anims)
										animPropID = pr.PropID
										animNextClip = pr.AnimClip
										sendAnim = true
									}
								}
								ns.mu.Unlock()
								if sendAnim {
									ns.sendJSON(WireMsg{Type: "PROP_ANIM", PropID: animPropID, AnimClip: animNextClip})
								}
							}
						} else if lookedAt.Kind == "peer" && !ghostActive && rl.IsKeyPressed(rl.KeyE) {
							invOpen, transferModalOpen = true, true
						}
					}
					if rl.IsKeyPressed(rl.KeyZero) {
						localManualClip = -1
						ns.addChat("[ANIM]: Avatar auto-locomotion (Idle/Walk/Run) ON")
					}
					for clipKey := 0; clipKey < 9; clipKey++ {
						if rl.IsKeyPressed(int32(rl.KeyOne + clipKey)) {
							if aSet, ok := anims[localAvHash]; ok && len(aSet.Anims) > 0 && clipKey < len(aSet.Anims) {
								localManualClip = clipKey
								aSet.ClipIdx = clipKey
								aSet.Frame = 0
								ns.addChat(fmt.Sprintf("[ANIM]: Pinned avatar clip %d/%d ([0] for Auto)", clipKey+1, len(aSet.Anims)))
							}
						}
					}
					if ghostActive {
						if rl.IsKeyPressed(rl.KeyK) {
							bestSnapDist := float32(6.0)
							bestSnapPos := ghostPos
							snappedAny := false
							ns.mu.RLock()
							for _, pr := range ns.props {
								if pr.PropID == editPropID {
									continue
								}
								d := rl.Vector3Distance(ghostPos, pr.Pos)
								if d < bestSnapDist {
									rad := float32(0.45) * clampFloat32(pr.Scale, 0.25, 25.0)
									yH := float32(0.9) * clampFloat32(pr.Scale, 0.25, 25.0)
									if m, hasM := models[pr.Hash]; hasM && m.MeshCount > 0 {
										bb := rl.GetModelBoundingBox(m)
										if extX := (bb.Max.X - bb.Min.X) * pr.Scale * 0.5; extX > 0.05 {
											rad = extX
										}
										if extY := (bb.Max.Y - bb.Min.Y) * pr.Scale; extY > 0.05 {
											yH = extY
										}
									}
									dx, dz := ghostPos.X-pr.Pos.X, ghostPos.Z-pr.Pos.Z
									if ghostPos.Y >= pr.Pos.Y+yH*0.65 {
										bestSnapPos = rl.NewVector3(pr.Pos.X, pr.Pos.Y+yH, pr.Pos.Z)
									} else if math.Abs(float64(dx)) >= math.Abs(float64(dz)) {
										signX := float32(1.0)
										if dx < 0 {
											signX = -1.0
										}
										bestSnapPos = rl.NewVector3(pr.Pos.X+signX*(rad*2.0), pr.Pos.Y, pr.Pos.Z)
									} else {
										signZ := float32(1.0)
										if dz < 0 {
											signZ = -1.0
										}
										bestSnapPos = rl.NewVector3(pr.Pos.X, pr.Pos.Y, pr.Pos.Z+signZ*(rad*2.0))
									}
									bestSnapDist = d
									snappedAny = true
								}
							}
							ns.mu.RUnlock()
							if snappedAny {
								ghostPos = bestSnapPos
								ghostYOff = bestSnapPos.Y - (headPos.Y - 1.65)
								sfx.Play(sfx.keyClick, cfg.AmbientVol)
								ns.addChat(fmt.Sprintf("[SNAP]: Snapped preview flush to (%.1f, %.1f, %.1f)", ghostPos.X, ghostPos.Y, ghostPos.Z))
							} else {
								ns.addChat("[SNAP]: No nearby prop within 6m to snap against.")
							}
						}
						if rl.IsKeyPressed(rl.KeyN) && hasGhostSurfNormal {
							nLen := float64(rl.Vector3Length(ghostSurfNormal))
							if nLen > 0.001 {
								n := rl.Vector3Normalize(ghostSurfNormal)
								ghostPitchOff = float32(math.Atan2(float64(n.Z), math.Max(0.05, math.Abs(float64(n.Y)))) * (180.0 / math.Pi))
								ghostRollOff = float32(-math.Atan2(float64(n.X), math.Max(0.05, math.Abs(float64(n.Y)))) * (180.0 / math.Pi))
								ns.addChat(fmt.Sprintf("[ALIGN]: Matched surface normal (pitch=%.0f, roll=%.0f)", ghostPitchOff, ghostRollOff))
							}
						}
						if rl.IsKeyPressed(rl.KeyR) {
							ghostYawOff, ghostPitchOff, ghostRollOff, ghostYOff, ghostScale, ghostAnimClip = 0, 0, 0, 0, 1.0, 0
							ns.addChat("[BUILD]: Reset prop rotation, tilt, height, scale, and anim")
						}
						if rl.IsKeyPressed(rl.KeyZero) {
							ghostPitchOff, ghostRollOff = 0, 0
							ns.addChat("[BUILD]: Leveled pitch & roll to 0 deg")
						}
						if rl.IsKeyPressed(rl.KeyLeft) {
							ghostYawOff = float32(math.Round(float64(ghostYawOff-15.0)/15.0) * 15.0)
						}
						if rl.IsKeyPressed(rl.KeyRight) {
							ghostYawOff = float32(math.Round(float64(ghostYawOff+15.0)/15.0) * 15.0)
						}
						if rl.IsKeyPressed(rl.KeyA) && len(propInv) > 0 {
							chosen := propInv[propIdx%len(propInv)]
							if aSet, ok := anims[chosen.Hash]; ok && len(aSet.Anims) > 0 {
								if ghostAnimClip < 0 {
									ghostAnimClip = 0
								} else if ghostAnimClip+1 < len(aSet.Anims) {
									ghostAnimClip++
								} else {
									ghostAnimClip = -1
								}
							}
						}
						if rl.IsKeyDown(rl.KeyQ) {
							ghostYawOff -= 90 * dt
						}
						if rl.IsKeyDown(rl.KeyE) {
							ghostYawOff += 90 * dt
						}
						if rl.IsKeyDown(rl.KeyZ) {
							ghostPitchOff += 90 * dt
						}
						if rl.IsKeyDown(rl.KeyX) {
							ghostRollOff += 90 * dt
						}
						if rl.IsKeyDown(rl.KeyPageUp) {
							ghostYOff += 1.5 * dt
						}
						if rl.IsKeyDown(rl.KeyPageDown) {
							ghostYOff -= 1.5 * dt
						}
						if rl.IsKeyPressed(rl.KeyEqual) {
							ghostScale = clampFloat32(ghostScale+0.25, 0.25, 10.0)
						}
						if rl.IsKeyPressed(rl.KeyMinus) {
							ghostScale = clampFloat32(ghostScale-0.25, 0.25, 10.0)
						}
						if rl.IsKeyPressed(rl.KeyF4) {
							spawn = headPos
							ns.sendJSON(WireMsg{Type: "CHAT", Channel: "global", Text: fmt.Sprintf("/setspawn %.2f %.2f %.2f", spawn.X, spawn.Y, spawn.Z)})
						}
					} else if rl.IsKeyPressed(rl.KeyX) && (len(moveUndoStack) > 0 || len(ownedProps) > 0) {
						if len(moveUndoStack) > 0 {
							snap := moveUndoStack[len(moveUndoStack)-1]
							moveUndoStack = moveUndoStack[:len(moveUndoStack)-1]
							ns.mu.Lock()
							if pr, ok := ns.props[snap.PropID]; ok {
								moveRedoStack = append(moveRedoStack, propTransformSnapshot{
									PropID: pr.PropID, Pos: pr.Pos, Yaw: pr.Yaw, Pitch: pr.Pitch, Roll: pr.Roll, Scale: pr.Scale, AnimClip: pr.AnimClip,
								})
								pr.Pos, pr.Yaw, pr.Pitch, pr.Roll, pr.Scale, pr.AnimClip = snap.Pos, snap.Yaw, snap.Pitch, snap.Roll, snap.Scale, snap.AnimClip
								cp := *pr
								ns.mu.Unlock()
								ns.sendJSON(WireMsg{
									Type: "PROP_SPAWN", PropID: cp.PropID, Hash: cp.Hash, Text: cp.Text,
									Pos: []float32{cp.Pos.X, cp.Pos.Y, cp.Pos.Z}, Yaw: cp.Yaw, Pitch: cp.Pitch, Roll: cp.Roll, Scale: cp.Scale, AnimClip: cp.AnimClip,
								})
								ns.addChat(fmt.Sprintf("[UNDO]: Reverted transform on prop %s", cp.PropID[:minInt(6, len(cp.PropID))]))
							} else {
								ns.mu.Unlock()
							}
						} else {
							lastID := ownedProps[len(ownedProps)-1]
							ownedProps = ownedProps[:len(ownedProps)-1]
							ns.mu.Lock()
							delete(ns.props, lastID)
							ns.mu.Unlock()
							ns.sendJSON(WireMsg{Type: "PROP_REMOVE", PropID: lastID})
							ns.addChat(fmt.Sprintf("[PROP]: Undid prop %s (%d left in undo stack)", lastID[:minInt(6, len(lastID))], len(ownedProps)))
						}
					} else if rl.IsKeyPressed(rl.KeyY) && len(moveRedoStack) > 0 {
						snap := moveRedoStack[len(moveRedoStack)-1]
						moveRedoStack = moveRedoStack[:len(moveRedoStack)-1]
						ns.mu.Lock()
						if pr, ok := ns.props[snap.PropID]; ok {
							moveUndoStack = append(moveUndoStack, propTransformSnapshot{
								PropID: pr.PropID, Pos: pr.Pos, Yaw: pr.Yaw, Pitch: pr.Pitch, Roll: pr.Roll, Scale: pr.Scale, AnimClip: pr.AnimClip,
							})
							pr.Pos, pr.Yaw, pr.Pitch, pr.Roll, pr.Scale, pr.AnimClip = snap.Pos, snap.Yaw, snap.Pitch, snap.Roll, snap.Scale, snap.AnimClip
							cp := *pr
							ns.mu.Unlock()
							ns.sendJSON(WireMsg{
								Type: "PROP_SPAWN", PropID: cp.PropID, Hash: cp.Hash, Text: cp.Text,
								Pos: []float32{cp.Pos.X, cp.Pos.Y, cp.Pos.Z}, Yaw: cp.Yaw, Pitch: cp.Pitch, Roll: cp.Roll, Scale: cp.Scale, AnimClip: cp.AnimClip,
							})
							ns.addChat(fmt.Sprintf("[REDO]: Re-applied transform on prop %s", cp.PropID[:minInt(6, len(cp.PropID))]))
						} else {
							ns.mu.Unlock()
						}
					}
					if rl.IsKeyPressed(rl.KeyP) {
						if manifest.Rules.PlacementMode == "forbid" {
							sfx.Play(sfx.errorSnd, cfg.AmbientVol)
							ns.addChat("[PROP ERR]: Prop placement is disabled in this world.")
						} else {
							if len(propInv) == 0 {
								boxB := buildBoxGLB(0.9, 0.9, 0.9)
								h := fileSHA256(boxB)
								p := filepath.Join(itemsDir, "crate.glb")
								_ = os.WriteFile(p, boxB, 0644)
								_ = os.WriteFile(filepath.Join(cacheDir, h+".glb"), boxB, 0644)
								localAssets[h] = boxB
								propInv = scanInventoryFolder(itemsDir, "prop", cacheDir, kp.PubHex(), 20*1024*1024, localAssets)
							}
							if len(propInv) > 0 {
								chosen := propInv[propIdx%len(propInv)]
								placePos := sanitizeVec3(ghostPos, rl.NewVector3(headPos.X, headPos.Y-1.65, headPos.Z-2.5))
								placeYaw := sanitizeFloat32(ghostYaw, 0)
								placeScale := clampFloat32(sanitizeFloat32(ghostScale, 1.0), 0.25, 25.0)
								pid := editPropID
								wasEdit := pid != ""
								if !wasEdit {
									idBytes := make([]byte, 8)
									_, _ = rand.Read(idBytes)
									pid = hex.EncodeToString(idBytes)
								}
								if rawB, err := os.ReadFile(filepath.Join(cacheDir, chosen.Hash+".glb")); err == nil && len(rawB) > 0 {
									ns.mu.Lock()
									if _, ok := ns.localAssets[chosen.Hash]; !ok {
										ns.localAssets[chosen.Hash] = rawB
									}
									ns.mu.Unlock()
								}
								if _, ok := models[chosen.Hash]; !ok {
									m, a := loadModelWithAnims(filepath.Join(cacheDir, chosen.Hash+".glb"), fogShader, cfg.EnableFog || cfg.HorrorMode)
									if m.MeshCount > 0 {
										models[chosen.Hash] = m
										if a != nil {
											anims[chosen.Hash] = a
										}
									}
								}
								ns.mu.Lock()
								ns.requested[chosen.Hash] = true
								ns.mu.Unlock()
								wp := &WorldProp{
									PropID: pid, Owner: kp.PubHex(), Hash: chosen.Hash, Text: ghostText, Pos: placePos,
									Yaw: placeYaw, Pitch: sanitizeFloat32(ghostPitchOff, 0), Roll: sanitizeFloat32(ghostRollOff, 0), Scale: placeScale, AnimClip: ghostAnimClip,
								}
								ns.mu.Lock()
								ns.props[pid] = wp
								ns.mu.Unlock()
								if !wasEdit {
									ownedProps = append(ownedProps, pid)
									if len(ownedProps) > 16 {
										ownedProps = ownedProps[len(ownedProps)-16:]
									}
									ns.mu.RLock()
									totP := len(ns.props)
									ns.mu.RUnlock()
									log.Printf("[PROP SPAWN] id=%s hash=%s pos=(%.2f,%.2f,%.2f) scale=%.2f total_props=%d", pid, chosen.Hash[:12], placePos.X, placePos.Y, placePos.Z, placeScale, totP)
									sessionPropsPlaced++
									ns.addChat(fmt.Sprintf("[PROP]: Placed %s at (%.1f, %.1f, %.1f) [total:%d]", chosen.Name, placePos.X, placePos.Y, placePos.Z, totP))
								} else {
									editPropID = ""
									ghostActive = false
									sessionPropsMoved++
									ns.addChat("[PROP]: Moved prop " + pid[:minInt(6, len(pid))])
								}
								sfx.Play(sfx.placeSound, cfg.AmbientVol)
								ns.sendJSON(WireMsg{
									Type: "PROP_SPAWN", PropID: pid, Hash: chosen.Hash, Text: ghostText,
									Pos: []float32{placePos.X, placePos.Y, placePos.Z}, Yaw: placeYaw, Pitch: sanitizeFloat32(ghostPitchOff, 0), Roll: sanitizeFloat32(ghostRollOff, 0), Scale: placeScale, AnimClip: ghostAnimClip,
								})
								ghostText = ""
							}
						}
					}
					if cursorLocked {
						if walkMode {
							var propBoxes []rl.BoundingBox
							if cfg.PropCollision {
								ns.mu.RLock()
								for _, pr := range ns.props {
									if pr.PropID == editPropID {
										continue
									}
									rad := float32(0.45) * clampFloat32(pr.Scale, 0.25, 25.0)
									propBoxes = append(propBoxes, rl.NewBoundingBox(
										rl.NewVector3(pr.Pos.X-rad, pr.Pos.Y, pr.Pos.Z-rad),
										rl.NewVector3(pr.Pos.X+rad, pr.Pos.Y+rad*2.0, pr.Pos.Z+rad),
									))
								}
								ns.mu.RUnlock()
							}
							prevWalkPos := headPos
							resolveWalkMovement(&cam, &headPos, spawn, worldModel, propBoxes, dt, cfg.MouseSens, &velY, &grounded, thirdPerson, thirdPersonDist)
							if !grounded && velY > 5.5 {
								sfx.Play(sfx.jumpSnd, cfg.AmbientVol*0.65)
							}
							if grounded && rl.Vector3Distance(prevWalkPos, headPos) > 0.01 {
								stepPhase := math.Mod(rl.GetTime()*2.6, 1.0)
								if stepPhase < float64(dt)*2.6 {
									sfx.Play(sfx.stepSound, cfg.AmbientVol*0.55)
								}
							}
						} else {
							resolveFlyMovement(&cam, &headPos, dt, cfg.MouseSens, thirdPerson, thirdPersonDist)
						}
					}
					pttMu.Lock()
					pttActive = rl.IsKeyDown(rl.KeyV)
					pttMu.Unlock()
				}
			}
		} else {
			pttMu.Lock()
			pttActive = false
			pttMu.Unlock()
			if (rl.IsKeyDown(rl.KeyLeftControl) || rl.IsKeyDown(rl.KeyRightControl)) && rl.IsKeyPressed(rl.KeyC) && chatInput != "" {
				_ = setClipboardSafe(chatInput)
			}
			if (rl.IsKeyDown(rl.KeyLeftControl) || rl.IsKeyDown(rl.KeyRightControl)) && rl.IsKeyPressed(rl.KeyV) {
				chatInput += sanitizeText(getClipboardSafe(), 200)
			}
			if rl.IsKeyPressed(rl.KeyUp) && len(chatHistory) > 0 && chatHistIdx > 0 {
				chatHistIdx--
				chatInput = chatHistory[chatHistIdx]
			} else if rl.IsKeyPressed(rl.KeyDown) && len(chatHistory) > 0 {
				if chatHistIdx < len(chatHistory)-1 {
					chatHistIdx++
					chatInput = chatHistory[chatHistIdx]
				} else {
					chatHistIdx = len(chatHistory)
					chatInput = ""
				}
			}
			typedAny := false
			for ch := rl.GetCharPressed(); ch > 0; ch = rl.GetCharPressed() {
				if ch >= 32 && ch <= 126 && len([]rune(chatInput)) < 240 {
					chatInput += string(rune(ch))
					typedAny = true
				}
			}
			if typedAny {
				sfx.Play(sfx.keyClick, cfg.AmbientVol*0.5)
			}
			if (rl.IsKeyPressed(rl.KeyBackspace) || rl.IsKeyPressedRepeat(rl.KeyBackspace)) && len(chatInput) > 0 {
				runes := []rune(chatInput)
				chatInput = string(runes[:len(runes)-1])
			}
			if rl.IsKeyPressed(rl.KeyEnter) {
				txt := strings.TrimSpace(chatInput)
				if txt != "" {
					chatHistory = append(chatHistory, txt)
					switch {
					case txt == "/help":
						ns.addChat("[HELP]: /help, /whois, /near, /inspect, /stack, /align, /recap, /glitch, /copyprop, /pasteprop, /pin, /pins, /tppin, /unpin, /delpin, /renamepin, /quiet, /theme, /sky, /ignore, /unignore, /exportradius, /importworld, /stamp, /prune, /reloadlua, /wave, /nod, /dance, /sit, /horror, /unglitch, /blockhash, /unblockhash, /pubkey, /copykey, /uploadavatar, /openavatars, /clear, /chatlog, /range, /portals, /clearmyprops, /labelprop, /exportworld, /nick, /say, /w, /me, /outfit, /connect")
						ns.addChat("[ADMIN]: /setspawn, /setenv, /setmotd, /setplacement, /horrormode, /addportal, /delportal, /clearportals, /setradio, /clearradio, /banfeed, /federatedbans, /blockhash, /unblockhash, /backupprops, /backups, /restoreprops, /powbits, /maxplayers, /admins, /whois, /addadmin, /unban, /kick, /ban, /clearprops")
					case txt == "/inspect":
						lookRay := rl.NewRay(cam.Position, rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position)))
						bestD := float32(8.0)
						var hitProp *WorldProp
						ns.mu.RLock()
						for _, pr := range ns.props {
							rad := float32(0.55) * clampFloat32(pr.Scale, 0.25, 25.0)
							box := rl.NewBoundingBox(rl.NewVector3(pr.Pos.X-rad, pr.Pos.Y, pr.Pos.Z-rad), rl.NewVector3(pr.Pos.X+rad, pr.Pos.Y+rad*2.0, pr.Pos.Z+rad))
							if hit := rl.GetRayCollisionBox(lookRay, box); hit.Hit && hit.Distance < bestD {
								bestD = hit.Distance
								cp := *pr
								hitProp = &cp
							}
						}
						ns.mu.RUnlock()
						if hitProp == nil {
							ns.addChat("[INSPECT]: Look directly at a prop within 8m and run /inspect.")
						} else {
							clipCnt := 0
							if aSet, ok := anims[hitProp.Hash]; ok {
								clipCnt = len(aSet.Anims)
							}
							ns.addChat(fmt.Sprintf("[INSPECT]: id=%s owner=%s hash=%s scale=%.2f anim=%d/%d label=%q",
								hitProp.PropID[:minInt(8, len(hitProp.PropID))],
								hitProp.Owner[:minInt(8, len(hitProp.Owner))],
								hitProp.Hash[:minInt(12, len(hitProp.Hash))],
								hitProp.Scale, hitProp.AnimClip, clipCnt, hitProp.Text))
						}
					case txt == "/prune":
						activeHashes := make(map[string]bool)
						for _, it := range avatarInv {
							activeHashes[strings.ToLower(it.Hash)] = true
						}
						for _, it := range propInv {
							activeHashes[strings.ToLower(it.Hash)] = true
						}
						if isValidHex64(localAvHash) {
							activeHashes[strings.ToLower(localAvHash)] = true
						}
						ns.mu.RLock()
						for _, pr := range ns.props {
							activeHashes[strings.ToLower(pr.Hash)] = true
						}
						for _, p := range ns.peers {
							if isValidHex64(p.AvatarHash) {
								activeHashes[strings.ToLower(p.AvatarHash)] = true
							}
						}
						ns.mu.RUnlock()
						entries, err := os.ReadDir(cacheDir)
						removedCnt := 0
						var freedBytes int64
						if err == nil {
							cutoff := time.Now().Add(-14 * 24 * time.Hour)
							for _, e := range entries {
								if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".glb") {
									continue
								}
								h := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
								if activeHashes[strings.ToLower(h)] {
									continue
								}
								if info, iErr := e.Info(); iErr == nil && info.ModTime().Before(cutoff) {
									freedBytes += info.Size()
									if os.Remove(filepath.Join(cacheDir, e.Name())) == nil {
										removedCnt++
									}
								}
							}
						}
						ns.addChat(fmt.Sprintf("[PRUNE]: Removed %d stale cached .glb file(s) (>14d, freed %s).", removedCnt, formatByteSize(freedBytes)))
					case strings.HasPrefix(txt, "/importworld "):
						if manifest.Rules.PlacementMode == "forbid" {
							ns.addChat("[IMPORT ERR]: Prop placement is disabled in this world.")
							break
						}
						rawPath := strings.TrimSpace(strings.TrimPrefix(txt, "/importworld "))
						if !filepath.IsAbs(rawPath) {
							if _, stErr := os.Stat(rawPath); stErr != nil {
								rawPath = filepath.Join(exportsDir, rawPath)
							}
						}
						rawBytes, err := os.ReadFile(rawPath)
						if err != nil {
							ns.addChat("[IMPORT ERR]: Could not read snapshot: " + err.Error())
							break
						}
						type snapshotProp struct {
							ID       string    `toml:"id"`
							Hash     string    `toml:"hash"`
							Owner    string    `toml:"owner"`
							Text     string    `toml:"text"`
							Pos      []float32 `toml:"pos"`
							Yaw      float32   `toml:"yaw"`
							Pitch    float32   `toml:"pitch"`
							Roll     float32   `toml:"roll"`
							Scale    float32   `toml:"scale"`
							AnimClip int       `toml:"anim_clip"`
						}
						var snap struct {
							Props []snapshotProp `toml:"props"`
						}
						if _, err := toml.Decode(string(rawBytes), &snap); err != nil || len(snap.Props) == 0 {
							ns.addChat("[IMPORT ERR]: Invalid or empty snapshot TOML.")
							break
						}
						importedCnt := 0
						for _, bp := range snap.Props {
							hLower := strings.ToLower(strings.TrimSpace(bp.Hash))
							if !isValidHex64(hLower) || !finiteVec3(bp.Pos) {
								continue
							}
							sc := clampFloat32(sanitizeFloat32(bp.Scale, 1.0), 0.25, 25.0)
							idBytes := make([]byte, 8)
							_, _ = rand.Read(idBytes)
							pid := hex.EncodeToString(idBytes)
							pPos := rl.NewVector3(bp.Pos[0], bp.Pos[1], bp.Pos[2])
							lbl := sanitizeText(bp.Text, 80)
							if lbl == "" {
								lbl = sanitizeText(bp.ID, 80)
							}
							wp := &WorldProp{
								PropID: pid, Owner: kp.PubHex(), Hash: hLower,
								Text: lbl, Pos: pPos,
								Yaw: sanitizeFloat32(bp.Yaw, 0), Pitch: sanitizeFloat32(bp.Pitch, 0), Roll: sanitizeFloat32(bp.Roll, 0),
								Scale: sc, AnimClip: bp.AnimClip,
							}
							ns.mu.Lock()
							ns.props[pid] = wp
							needReq := false
							if !ns.requested[hLower] {
								ns.requested[hLower] = true
								if _, err := os.Stat(filepath.Join(cacheDir, hLower+".glb")); err == nil {
									ns.readyModels = append(ns.readyModels, hLower)
								} else {
									needReq = true
								}
							}
							ns.mu.Unlock()
							if needReq {
								ns.sendJSON(WireMsg{Type: "REQ_ASSET", Hash: hLower})
							}
							ownedProps = append(ownedProps, pid)
							ns.sendJSON(WireMsg{
								Type: "PROP_SPAWN", PropID: pid, Hash: hLower, Text: wp.Text,
								Pos: []float32{pPos.X, pPos.Y, pPos.Z}, Yaw: wp.Yaw, Pitch: wp.Pitch, Roll: wp.Roll,
								Scale: sc, AnimClip: bp.AnimClip,
							})
							importedCnt++
						}
						ns.addChat(fmt.Sprintf("[IMPORT]: Imported %d prop(s) from %s", importedCnt, filepath.Base(rawPath)))
					case strings.HasPrefix(txt, "/stamp "):
						if manifest.Rules.PlacementMode == "forbid" {
							sfx.Play(sfx.errorSnd, cfg.AmbientVol)
							ns.addChat("[STAMP ERR]: Prop placement is disabled in this world.")
							break
						}
						rawPath := strings.TrimSpace(strings.TrimPrefix(txt, "/stamp "))
						if !filepath.IsAbs(rawPath) {
							if _, stErr := os.Stat(rawPath); stErr != nil {
								rawPath = filepath.Join(exportsDir, rawPath)
							}
						}
						rawBytes, err := os.ReadFile(rawPath)
						if err != nil {
							ns.addChat("[STAMP ERR]: Could not read blueprint: " + err.Error())
							break
						}
						type stampProp struct {
							Hash     string    `toml:"hash"`
							Text     string    `toml:"text"`
							Pos      []float32 `toml:"pos"`
							Yaw      float32   `toml:"yaw"`
							Pitch    float32   `toml:"pitch"`
							Roll     float32   `toml:"roll"`
							Scale    float32   `toml:"scale"`
							AnimClip int       `toml:"anim_clip"`
						}
						var bpDoc struct {
							Props []stampProp `toml:"props"`
						}
						if _, err := toml.Decode(string(rawBytes), &bpDoc); err != nil || len(bpDoc.Props) == 0 || !finiteVec3(bpDoc.Props[0].Pos) {
							ns.addChat("[STAMP ERR]: Blueprint missing valid [[props]] entry with 3D pos.")
							break
						}
						anchor := rl.NewVector3(bpDoc.Props[0].Pos[0], bpDoc.Props[0].Pos[1], bpDoc.Props[0].Pos[2])
						destOrigin := rl.NewVector3(headPos.X+forward.X*3.0, headPos.Y-1.65, headPos.Z+forward.Z*3.0)
						stamped := 0
						for _, sp := range bpDoc.Props {
							hLower := strings.ToLower(strings.TrimSpace(sp.Hash))
							if !isValidHex64(hLower) || !finiteVec3(sp.Pos) {
								continue
							}
							offX := sp.Pos[0] - anchor.X
							offY := sp.Pos[1] - anchor.Y
							offZ := sp.Pos[2] - anchor.Z
							posOut := rl.NewVector3(destOrigin.X+offX, destOrigin.Y+offY, destOrigin.Z+offZ)
							sc := clampFloat32(sanitizeFloat32(sp.Scale, 1.0), 0.25, 25.0)
							idBytes := make([]byte, 8)
							_, _ = rand.Read(idBytes)
							pid := hex.EncodeToString(idBytes)
							wp := &WorldProp{
								PropID: pid, Owner: kp.PubHex(), Hash: hLower, Text: sanitizeText(sp.Text, 80),
								Pos: posOut, Yaw: sanitizeFloat32(sp.Yaw, 0), Pitch: sanitizeFloat32(sp.Pitch, 0), Roll: sanitizeFloat32(sp.Roll, 0),
								Scale: sc, AnimClip: sp.AnimClip,
							}
							ns.mu.Lock()
							ns.props[pid] = wp
							needReq := false
							if !ns.requested[hLower] {
								ns.requested[hLower] = true
								if _, err := os.Stat(filepath.Join(cacheDir, hLower+".glb")); err == nil {
									ns.readyModels = append(ns.readyModels, hLower)
								} else {
									needReq = true
								}
							}
							ns.mu.Unlock()
							if needReq {
								ns.sendJSON(WireMsg{Type: "REQ_ASSET", Hash: hLower})
							}
							ownedProps = append(ownedProps, pid)
							ns.sendJSON(WireMsg{
								Type: "PROP_SPAWN", PropID: pid, Hash: hLower, Text: wp.Text,
								Pos: []float32{posOut.X, posOut.Y, posOut.Z}, Yaw: wp.Yaw, Pitch: wp.Pitch, Roll: wp.Roll,
								Scale: sc, AnimClip: wp.AnimClip,
							})
							stamped++
						}
						sfx.Play(sfx.placeSound, cfg.AmbientVol)
						ns.addChat(fmt.Sprintf("[STAMP]: Stamped %d prop(s) from %s", stamped, filepath.Base(rawPath)))
					case txt == "/reloadlua":
						if luaEnv != nil {
							luaEnv.Close()
						}
						luaEnv = loadWorldLua(envGLBPath)
						if luaEnv != nil {
							ns.addChat("[WORLD]: Reloaded local world.lua script.")
						} else {
							ns.addChat("[WORLD]: No valid world.lua script found for current world.")
						}
					case txt == "/whois" || strings.HasPrefix(txt, "/whois "):
						q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(txt, "/whois")))
						ns.mu.RLock()
						if q == "" {
							ns.mu.RUnlock()
							ns.addChat(fmt.Sprintf("[WHOIS SELF]: %s | pub=%s | av=%s | pos=(%.1f,%.1f,%.1f)",
								formatPeerTag(nick, kp.PubHex()), kp.PubHex()[:16]+"...", localAvHash[:minInt(12, len(localAvHash))], headPos.X, headPos.Y, headPos.Z))
						} else {
							var found *RemotePeer
							var isBlk bool
							for pub, p := range ns.peers {
								if strings.HasPrefix(strings.ToLower(pub), q) ||
									strings.Contains(strings.ToLower(p.Nick), q) ||
									strings.EqualFold(formatPeerTag(p.Nick, pub), q) {
									cp := *p
									found = &cp
									isBlk = ns.blockedPeers[pub]
									break
								}
							}
							ns.mu.RUnlock()
							if found == nil {
								ns.addChat("[WHOIS]: No peer matching " + q)
							} else {
								dist := rl.Vector3Distance(headPos, found.Pos)
								avShort := found.AvatarHash
								if len(avShort) > 12 {
									avShort = avShort[:12]
								}
								ns.addChat(fmt.Sprintf("[WHOIS]: %s | pub=%s | dist=%.1fm | av=%s | blocked=%v",
									formatPeerTag(found.Nick, found.PubKey), found.PubKey[:16]+"...", dist, avShort, isBlk))
							}
						}
					case txt == "/near" || strings.HasPrefix(txt, "/near "):
						radN := float32(25.0)
						if argN := strings.TrimSpace(strings.TrimPrefix(txt, "/near")); argN != "" {
							if v, err := strconv.ParseFloat(argN, 32); err == nil && v > 1.0 && v <= 500 {
								radN = float32(v)
							}
						}
						ns.mu.RLock()
						var nearPeers []string
						for _, p := range ns.peers {
							if time.Since(p.LastSeen) <= 12*time.Second && !ns.blockedPeers[p.PubKey] {
								d := rl.Vector3Distance(headPos, p.Pos)
								if d <= radN {
									nearPeers = append(nearPeers, fmt.Sprintf("%s (%.1fm)", formatPeerTag(p.Nick, p.PubKey), d))
								}
							}
						}
						var nearProps []string
						for _, pr := range ns.props {
							d := rl.Vector3Distance(headPos, pr.Pos)
							if d <= radN {
								lbl := pr.PropID[:minInt(6, len(pr.PropID))]
								if strings.TrimSpace(pr.Text) != "" {
									lbl = pr.Text
								}
								nearProps = append(nearProps, fmt.Sprintf("%s (%.1fm)", lbl, d))
							}
						}
						ns.mu.RUnlock()
						pList := "(none)"
						if len(nearPeers) > 0 {
							pList = strings.Join(nearPeers, ", ")
						}
						prList := "(none)"
						if len(nearProps) > 0 {
							if len(nearProps) > 6 {
								nearProps = append(nearProps[:6], fmt.Sprintf("+%d more", len(nearProps)-6))
							}
							prList = strings.Join(nearProps, ", ")
						}
						ns.addChat(fmt.Sprintf("[NEAR <=%.0fm]: Peers: %s | Props: %s", radN, pList, prList))
					case txt == "/recap":
						ns.mu.RLock()
						peerNow := len(ns.peers)
						propNow := len(ns.props)
						ns.mu.RUnlock()
						durMin := time.Since(sessionStartedAt).Minutes()
						recapTxt := fmt.Sprintf("Rektor87 Session Recap (%s)\nWorld: %s (%s)\nDuration: %.1f min | Server hops: %d | Props placed: %d | Props moved: %d | Active peers: %d | Active props: %d\n",
							time.Now().Format("2006-01-02 15:04:05"), manifest.World.Title, activeServer, durMin, sessionServerHops, sessionPropsPlaced, sessionPropsMoved, peerNow, propNow)
						fnRecap := fmt.Sprintf("recap_%s.txt", time.Now().Format("20060102_150405"))
						_ = os.WriteFile(filepath.Join(exportsDir, fnRecap), []byte(recapTxt), 0644)
						ns.addChat(fmt.Sprintf("[RECAP]: %.1fm online | placed=%d moved=%d hops=%d -> saved exports/%s", durMin, sessionPropsPlaced, sessionPropsMoved, sessionServerHops, fnRecap))
					case txt == "/glitch":
						if glitchRealmActive {
							glitchRealmActive = false
							retPos := safeSpawnPosition(worldModel, glitchReturnPos)
							curLook := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
							headPos = retPos
							cam.Position = retPos
							cam.Target = rl.Vector3Add(retPos, curLook)
							ns.addChat("[GLITCH REALM]: Restored reality.")
						} else {
							glitchRealmActive = true
							glitchRealmUntil = rl.GetTime() + 12.0
							glitchReturnPos = headPos
							sfx.Play(sfx.glitchSnd, cfg.AmbientVol)
							ns.addChatColor("[GLITCH REALM]: Local visual distortion triggered (12s or /unglitch).", rl.NewColor(255, 50, 140, 255))
						}
					case txt == "/unglitch":
						if glitchRealmActive {
							glitchRealmActive = false
							retPos := safeSpawnPosition(worldModel, glitchReturnPos)
							curLook := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
							headPos = retPos
							cam.Position = retPos
							cam.Target = rl.Vector3Add(retPos, curLook)
							ns.addChat("[GLITCH REALM]: Escaped back to reality.")
						}
					case txt == "/horror" || strings.HasPrefix(txt, "/horror "):
						arg := strings.TrimSpace(strings.TrimPrefix(txt, "/horror"))
						ns.mu.RLock()
						isOnline := ns.connected
						ns.mu.RUnlock()
						if isOnline {
							cmdSend := "/horrormode"
							if arg != "" {
								cmdSend = "/horrormode " + arg
							}
							ns.sendJSON(WireMsg{Type: "CHAT", Channel: "global", Text: cmdSend})
						} else {
							cfg.HorrorMode = !cfg.HorrorMode
							saveClientSettings(settingsPath, cfg)
							useSh := cfg.EnableFog || cfg.HorrorMode
							setModelFog(worldModel, useSh)
							for _, m := range models {
								setModelFog(m, useSh)
							}
							if cfg.HorrorMode {
								stalkerVisible = false
								stalkerNextSpawn = rl.GetTime() + 4.0
								ns.addChatColor("[HORROR]: Something is watching you in the dark...", rl.NewColor(235, 55, 75, 255))
							} else {
								stalkerVisible = false
								glitchRealmActive = false
								ns.addChat("[HORROR]: Lights restored.")
							}
						}
					case strings.HasPrefix(txt, "/blockhash "):
						hArg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(txt, "/blockhash ")))
						if isValidHex64(hArg) {
							cfg.BlockedHashes[hArg] = true
							saveClientSettings(settingsPath, cfg)
							ns.addChat("[BLOCKLIST]: Locally blocked asset hash " + hArg[:12] + "...")
						} else {
							ns.addChat("[BLOCKLIST]: Expected 64-char hex SHA-256 hash.")
						}
					case strings.HasPrefix(txt, "/unblockhash "):
						hArg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(txt, "/unblockhash ")))
						delete(cfg.BlockedHashes, hArg)
						saveClientSettings(settingsPath, cfg)
						ns.addChat("[BLOCKLIST]: Unblocked local asset hash " + hArg)
					case txt == "/pubkey":
						ns.addChat("[PUBKEY]: " + kp.PubHex())
					case txt == "/openavatars":
						openLocalFolderOS(avatarsDir)
						ns.addChat("[AVATAR]: Opened " + avatarsDir)
					case txt == "/uploadavatar" || strings.HasPrefix(txt, "/uploadavatar "):
						argP := strings.TrimSpace(strings.TrimPrefix(txt, "/uploadavatar"))
						if argP != "" {
							importLocalGLB(argP, "avatar")
						} else {
							launchPicker("Select Avatar .glb to Upload", "avatar")
						}
					case txt == "/portals":
						if len(manifest.Portals) == 0 {
							ns.addChat("[PORTAL]: No portals configured on this world.")
						} else {
							for i, pt := range manifest.Portals {
								ns.addChat(fmt.Sprintf("[PORTAL #%d]: %s -> %s", i+1, pt.Name, pt.URL))
							}
						}
					case strings.HasPrefix(txt, "/w "):
						rest := strings.TrimSpace(strings.TrimPrefix(txt, "/w "))
						parts := strings.SplitN(rest, " ", 2)
						if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
							q := strings.ToLower(parts[0])
							ns.mu.RLock()
							var tPub, tNick string
							for pub, p := range ns.peers {
								if strings.HasPrefix(strings.ToLower(pub), q) || strings.EqualFold(p.Nick, q) || strings.EqualFold(formatPeerTag(p.Nick, pub), q) {
									tPub, tNick = pub, p.Nick
									break
								}
							}
							ns.mu.RUnlock()
							if tPub != "" {
								ns.sendJSON(WireMsg{Type: "CHAT", Channel: "whisper", TargetPub: tPub, Text: strings.TrimSpace(parts[1])})
								ns.addChat(fmt.Sprintf("[WHISPER -> %s]: %s", formatPeerTag(tNick, tPub), strings.TrimSpace(parts[1])))
							} else {
								ns.addChat("[SYS]: No online peer matching " + parts[0])
							}
						}
					case strings.HasPrefix(txt, "/mint "):
						parts := strings.Fields(strings.TrimPrefix(txt, "/mint "))
						if len(parts) >= 2 {
							buyer := strings.ToLower(parts[0])
							free := strings.EqualFold(parts[1], "free")
							tHash := localAvHash
							if !isValidHex64(tHash) && len(propInv) > 0 {
								tHash = propInv[0].Hash
							}
							blockedByLic := cfg.CreatorLocks[strings.ToLower(tHash)]
							for _, it := range append(append([]InventoryItem(nil), propInv...), avatarInv...) {
								if strings.EqualFold(it.Hash, tHash) && it.License != nil && !it.IsCreator && !it.License.Transferable {
									blockedByLic = true
									break
								}
							}
							if blockedByLic {
								ns.addChat("[DRM]: Cannot mint/transfer - creator marked this item non-transferable.")
							} else if lic, err := kp.MintAssetLicense(tHash, buyer, free); err == nil {
								outLic := filepath.Join(cacheDir, fmt.Sprintf("%s_%s.license.json", tHash[:12], buyer[:8]))
								_ = saveAssetLicense(outLic, lic)
								ns.addChat("[MINTED]: Saved " + filepath.Base(outLic))
							} else {
								ns.addChat("[MINT ERR]: " + err.Error())
							}
						}
					case txt == "/setspawn" || strings.HasPrefix(txt, "/setspawn "):
						pos := headPos
						if strings.HasPrefix(txt, "/setspawn ") {
							var x, y, z float32
							if _, err := fmt.Sscanf(strings.TrimPrefix(txt, "/setspawn "), "%f %f %f", &x, &y, &z); err == nil {
								pos = rl.NewVector3(x, y, z)
							}
						}
						spawn = safeSpawnPosition(worldModel, pos)
						ns.sendJSON(WireMsg{Type: "CHAT", Channel: "global", Text: fmt.Sprintf("/setspawn %.2f %.2f %.2f", spawn.X, spawn.Y, spawn.Z)})
					case txt == "/chatlog":
						var cl strings.Builder
						ns.mu.RLock()
						for _, e := range ns.chatLog {
							fmt.Fprintf(&cl, "[%s] %s\n", e.Timestamp.Format("15:04:05"), e.Text)
						}
						ns.mu.RUnlock()
						fn := fmt.Sprintf("chatlog_%s.txt", time.Now().Format("20060102_150405"))
						_ = os.WriteFile(filepath.Join(exportsDir, fn), []byte(cl.String()), 0644)
						ns.addChat("[SYS]: Exported exports/" + fn)
					case txt == "/props":
						ns.mu.RLock()
						cnt := len(ns.props)
						var sample string
						for id, pr := range ns.props {
							sample = fmt.Sprintf("%s @ (%.1f,%.1f,%.1f) h=%s", id[:minInt(6, len(id))], pr.Pos.X, pr.Pos.Y, pr.Pos.Z, pr.Hash[:8])
							break
						}
						ns.mu.RUnlock()
						ns.addChat(fmt.Sprintf("[PROPS]: %d active | sample: %s", cnt, sample))
					case txt == "/clear":
						ns.clearChat()
					case txt == "/range":
						showRangeRing = !showRangeRing
					case txt == "/copykey":
						if setClipboardSafe(kp.PubHex()) {
							ns.addChat("[PUBKEY]: Copied " + kp.PubHex())
						} else {
							ns.addChat("[PUBKEY]: Clipboard unavailable (install xclip/xsel or wl-clipboard). Key: " + kp.PubHex())
						}
					case txt == "/clearmyprops":
						ns.sendJSON(WireMsg{Type: "CHAT", Channel: "global", Text: "/clearmyprops"})
					case txt == "/labelprop" || strings.HasPrefix(txt, "/labelprop "):
						labelArg := sanitizeText(expandEmojiShortcodes(strings.TrimSpace(strings.TrimPrefix(txt, "/labelprop"))), 80)
						lookRay := rl.NewRay(cam.Position, rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position)))
						bestD := float32(8.0)
						targetPID := ""
						ns.mu.RLock()
						for _, pr := range ns.props {
							rad := float32(0.55) * clampFloat32(pr.Scale, 0.25, 25.0)
							box := rl.NewBoundingBox(rl.NewVector3(pr.Pos.X-rad, pr.Pos.Y, pr.Pos.Z-rad), rl.NewVector3(pr.Pos.X+rad, pr.Pos.Y+rad*2.0, pr.Pos.Z+rad))
							if hit := rl.GetRayCollisionBox(lookRay, box); hit.Hit && hit.Distance < bestD {
								bestD = hit.Distance
								targetPID = pr.PropID
							}
						}
						ns.mu.RUnlock()
						if targetPID == "" {
							ns.addChat("[PROP]: Look directly at a prop within 8m and run /labelprop <text>")
						} else {
							ns.sendJSON(WireMsg{Type: "PROP_TEXT", PropID: targetPID, Text: labelArg})
						}
					case txt == "/fav" || strings.HasPrefix(txt, "/fav "):
						fields := strings.Fields(strings.TrimPrefix(txt, "/fav"))
						if len(fields) > 0 && strings.EqualFold(fields[0], "del") {
							target := activeServer
							if len(fields) > 1 {
								target = normalizeServerAddr(fields[1])
							}
							var kept []string
							for _, b := range cfg.Bookmarks {
								bAddr, _, _ := strings.Cut(b, "|")
								if !strings.EqualFold(normalizeServerAddr(bAddr), target) {
									kept = append(kept, b)
								}
							}
							cfg.Bookmarks = kept
							saveClientSettings(settingsPath, cfg)
							ns.addChat("[BOOKMARK]: Removed " + target)
						} else {
							target := activeServer
							noteParts := []string(nil)
							if len(fields) > 0 && !strings.EqualFold(fields[0], "add") {
								if strings.Contains(fields[0], ":") || strings.Contains(fields[0], ".") {
									target = normalizeServerAddr(fields[0])
									if len(fields) > 1 {
										noteParts = fields[1:]
									}
								} else {
									noteParts = fields
								}
							} else if len(fields) > 1 {
								target = normalizeServerAddr(fields[1])
								if len(fields) > 2 {
									noteParts = fields[2:]
								}
							}
							note := sanitizeText(strings.Join(noteParts, " "), 32)
							entryVal := target
							if note != "" {
								entryVal = target + "|" + note
							}
							updated := false
							for i, b := range cfg.Bookmarks {
								bAddr, _, _ := strings.Cut(b, "|")
								if strings.EqualFold(normalizeServerAddr(bAddr), target) {
									cfg.Bookmarks[i] = entryVal
									updated = true
									break
								}
							}
							if !updated && target != "" {
								cfg.Bookmarks = append(cfg.Bookmarks, entryVal)
							}
							saveClientSettings(settingsPath, cfg)
							ns.addChat("[BOOKMARK]: Saved " + entryVal + " (open [Tab] to browse)")
						}
					case strings.HasPrefix(txt, "/connect "):
						hopToServer(strings.TrimSpace(strings.TrimPrefix(txt, "/connect ")))
					case txt == "/wave" || txt == "/nod" || txt == "/dance" || txt == "/sit":
						em := strings.TrimPrefix(txt, "/")
						emoteName = em
						dur := 3.5
						if em == "sit" {
							dur = 30.0
						} else if em == "dance" {
							dur = 6.0
						}
						emoteUntil = rl.GetTime() + dur
						actVerb := map[string]string{"wave": "waves.", "nod": "nods.", "dance": "dances!", "sit": "sits down."}[em]
						ns.sendJSON(WireMsg{Type: "CHAT", Channel: "proximity", Text: "* " + actVerb})
						ns.addChatColor(fmt.Sprintf("* %s %s", formatPeerTag(nick, kp.PubHex()), actVerb), rl.NewColor(235, 195, 120, 255))
					case txt == "/exportradius" || strings.HasPrefix(txt, "/exportradius "):
						radM := float32(8.0)
						if argR := strings.TrimSpace(strings.TrimPrefix(txt, "/exportradius")); argR != "" {
							if v, err := strconv.ParseFloat(argR, 32); err == nil && v > 0.5 && v <= 200 {
								radM = float32(v)
							}
						}
						var sb strings.Builder
						cntR := 0
						ns.mu.RLock()
						for _, pr := range ns.props {
							if rl.Vector3Distance(headPos, pr.Pos) <= radM {
								fmt.Fprintf(&sb, "[[props]]\nid = %q\nhash = %q\nowner = %q\ntext = %q\npos = [%.3f, %.3f, %.3f]\nyaw = %.2f\npitch = %.2f\nroll = %.2f\nscale = %.2f\nanim_clip = %d\n\n",
									pr.PropID, pr.Hash, pr.Owner, pr.Text, pr.Pos.X, pr.Pos.Y, pr.Pos.Z, pr.Yaw, pr.Pitch, pr.Roll, pr.Scale, pr.AnimClip)
								cntR++
							}
						}
						ns.mu.RUnlock()
						if cntR == 0 {
							ns.addChat(fmt.Sprintf("[EXPORT]: No props found within %.1fm.", radM))
						} else {
							outP := filepath.Join(exportsDir, fmt.Sprintf("prefab_%.0fm_%s.toml", radM, time.Now().Format("20060102_150405")))
							_ = os.WriteFile(outP, []byte(sb.String()), 0644)
							ns.addChat(fmt.Sprintf("[EXPORT]: Saved %d prop(s) within %.1fm -> exports/%s", cntR, radM, filepath.Base(outP)))
						}
					case txt == "/exportworld":
						var sb strings.Builder
						ns.mu.RLock()
						for _, pr := range ns.props {
							fmt.Fprintf(&sb, "[[props]]\nid = %q\nhash = %q\nowner = %q\ntext = %q\npos = [%.3f, %.3f, %.3f]\nyaw = %.2f\npitch = %.2f\nroll = %.2f\nscale = %.2f\nanim_clip = %d\n\n",
								pr.PropID, pr.Hash, pr.Owner, pr.Text, pr.Pos.X, pr.Pos.Y, pr.Pos.Z, pr.Yaw, pr.Pitch, pr.Roll, pr.Scale, pr.AnimClip)
						}
						ns.mu.RUnlock()
						outP := filepath.Join(exportsDir, fmt.Sprintf("snapshot_%s.toml", time.Now().Format("20060102_150405")))
						_ = os.WriteFile(outP, []byte(sb.String()), 0644)
						ns.addChat("[EXPORT]: Saved exports/" + filepath.Base(outP))
					case strings.HasPrefix(txt, "/nick "):
						nn := sanitizeText(strings.TrimSpace(strings.TrimPrefix(txt, "/nick ")), 24)
						if nn != "" {
							nick = nn
							ns.mu.Lock()
							ns.nick = nick
							ns.mu.Unlock()
							cfg.Nick = nick
							saveClientSettings(settingsPath, cfg)
						}
					case strings.HasPrefix(txt, "/me "):
						act := sanitizeText(strings.TrimSpace(strings.TrimPrefix(txt, "/me ")), 160)
						ns.sendJSON(WireMsg{Type: "CHAT", Channel: "global", Text: "* " + act})
						ns.addChatColor(fmt.Sprintf("* %s %s", formatPeerTag(nick, kp.PubHex()), act), rl.NewColor(235, 195, 120, 255))
					case txt == "/anim" || strings.HasPrefix(txt, "/anim "):
						arg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(txt, "/anim")))
						aSet, hasA := anims[localAvHash]
						if !hasA || len(aSet.Anims) == 0 {
							ns.addChat("[ANIM]: Current avatar has no glTF animations.")
						} else if arg == "" || arg == "auto" || arg == "0" {
							localManualClip = -1
							ns.addChat(fmt.Sprintf("[ANIM]: Auto locomotion enabled (%d clip(s) available)", len(aSet.Anims)))
						} else if arg == "next" {
							nextC := (localActiveClip + 1) % len(aSet.Anims)
							localManualClip = nextC
							aSet.ClipIdx = nextC
							aSet.FrameFloat = 0
							aSet.Frame = 0
							ns.addChat(fmt.Sprintf("[ANIM]: Playing clip %d/%d", nextC+1, len(aSet.Anims)))
						} else if idxVal, err := strconv.Atoi(arg); err == nil && idxVal >= 1 && idxVal <= len(aSet.Anims) {
							localManualClip = idxVal - 1
							aSet.ClipIdx = idxVal - 1
							aSet.FrameFloat = 0
							aSet.Frame = 0
							ns.addChat(fmt.Sprintf("[ANIM]: Pinned clip %d/%d", idxVal, len(aSet.Anims)))
						} else {
							ns.addChat(fmt.Sprintf("[ANIM]: Usage: /anim <auto|next|1..%d> (clips=%d)", len(aSet.Anims), len(aSet.Anims)))
						}
					case txt == "/outfit" || strings.HasPrefix(txt, "/outfit "):
						fields := strings.Fields(strings.TrimPrefix(txt, "/outfit"))
						if len(fields) == 0 || fields[0] == "list" {
							if len(cfg.Outfits) == 0 {
								ns.addChat("[OUTFIT]: No saved outfits. Use /outfit save <slot> or /outfit <slot>")
							} else {
								for sl, op := range cfg.Outfits {
									ns.addChat(fmt.Sprintf("[OUTFIT %s]: nick=%q av=%s", sl, op.Nick, op.AvatarName))
								}
							}
						} else if fields[0] == "save" && len(fields) >= 2 {
							slot := sanitizeFileName(fields[1])
							avName := localAvHash[:minInt(8, len(localAvHash))]
							for _, it := range avatarInv {
								if it.Hash == localAvHash {
									avName = it.Name
									break
								}
							}
							cfg.Outfits[slot] = OutfitPreset{Nick: nick, AvatarHash: localAvHash, AvatarName: avName}
							saveClientSettings(settingsPath, cfg)
							ns.addChat("[OUTFIT]: Saved slot " + slot)
						} else {
							slot := sanitizeFileName(fields[0])
							if op, ok := cfg.Outfits[slot]; ok {
								if op.Nick != "" {
									nick = sanitizeText(op.Nick, 24)
									cfg.Nick = nick
								}
								if isValidHex64(op.AvatarHash) {
									localAvHash = op.AvatarHash
									cfg.AvatarHash = localAvHash
								}
								saveClientSettings(settingsPath, cfg)
								ns.mu.Lock()
								ns.nick = nick
								ns.localAvHash = localAvHash
								ns.mu.Unlock()
								ns.addChat("[OUTFIT]: Loaded slot " + slot)
							} else {
								ns.addChat("[OUTFIT]: Slot not found: " + slot)
							}
						}
					case strings.HasPrefix(txt, "/say "):
						ns.sendJSON(WireMsg{Type: "CHAT", Channel: "proximity", Text: strings.TrimSpace(strings.TrimPrefix(txt, "/say "))})
					case txt == "/tag" || strings.HasPrefix(txt, "/tag "):
						tagArg := sanitizeText(expandEmojiShortcodes(strings.TrimSpace(strings.TrimPrefix(txt, "/tag"))), 16)
						if strings.EqualFold(tagArg, "clear") || strings.EqualFold(tagArg, "off") {
							tagArg = ""
						}
						cfg.StatusTag = tagArg
						saveClientSettings(settingsPath, cfg)
						if cfg.StatusTag == "" {
							ns.addChat("[TAG]: Cleared custom status tag.")
						} else {
							ns.addChat("[TAG]: Set status tag to [" + cfg.StatusTag + "]")
						}
					case txt == "/align":
						if ghostActive {
							ghostYawOff = float32(math.Round(float64(ghostYawOff)/90.0) * 90.0)
							ghostPitchOff = 0
							ghostRollOff = 0
							ghostPos.X = float32(math.Round(float64(ghostPos.X)*2.0) / 2.0)
							ghostPos.Z = float32(math.Round(float64(ghostPos.Z)*2.0) / 2.0)
							ns.addChat("[ALIGN]: Snapped build preview to 90-deg angle & 0.5m grid.")
						} else if lookedAt != nil && lookedAt.Kind == "prop" && lookedAt.CanDelete {
							ns.mu.Lock()
							if pr, ok := ns.props[lookedAt.ID]; ok {
								moveUndoStack = append(moveUndoStack, propTransformSnapshot{
									PropID: pr.PropID, Pos: pr.Pos, Yaw: pr.Yaw, Pitch: pr.Pitch, Roll: pr.Roll, Scale: pr.Scale, AnimClip: pr.AnimClip,
								})
								moveRedoStack = nil
								pr.Yaw = float32(math.Round(float64(pr.Yaw)/90.0) * 90.0)
								pr.Pitch = 0
								pr.Roll = 0
								pr.Pos.X = float32(math.Round(float64(pr.Pos.X)*2.0) / 2.0)
								pr.Pos.Z = float32(math.Round(float64(pr.Pos.Z)*2.0) / 2.0)
								cp := *pr
								ns.mu.Unlock()
								ns.sendJSON(WireMsg{
									Type: "PROP_SPAWN", PropID: cp.PropID, Hash: cp.Hash, Text: cp.Text,
									Pos: []float32{cp.Pos.X, cp.Pos.Y, cp.Pos.Z}, Yaw: cp.Yaw, Pitch: 0, Roll: 0, Scale: cp.Scale, AnimClip: cp.AnimClip,
								})
								ns.addChat("[ALIGN]: Aligned prop to 90-deg angle & 0.5m grid.")
							} else {
								ns.mu.Unlock()
							}
						} else {
							ns.addChat("[ALIGN]: Enter Build Mode ([G]) or look at one of your props first.")
						}
					case txt == "/pins":
						srvNorm := normalizeServerAddr(activeServer)
						var foundPins []string
						for _, pRaw := range cfg.WaypointPins {
							parts := strings.SplitN(pRaw, "|", 3)
							if len(parts) == 3 && strings.EqualFold(normalizeServerAddr(parts[0]), srvNorm) {
								foundPins = append(foundPins, fmt.Sprintf("%s (%s)", parts[1], parts[2]))
							}
						}
						if len(foundPins) == 0 {
							ns.addChat("[PINS]: No waypoint pins on this world. Use /pin <name>")
						} else {
							ns.addChat("[PINS]: " + strings.Join(foundPins, " | "))
						}
					case strings.HasPrefix(txt, "/pin "):
						pName := sanitizeText(strings.TrimSpace(strings.TrimPrefix(txt, "/pin ")), 18)
						if pName != "" {
							srvNorm := normalizeServerAddr(activeServer)
							entry := fmt.Sprintf("%s|%s|%.1f,%.1f,%.1f", srvNorm, pName, headPos.X, headPos.Y-1.0, headPos.Z)
							var kept []string
							for _, pRaw := range cfg.WaypointPins {
								parts := strings.SplitN(pRaw, "|", 3)
								if len(parts) == 3 && strings.EqualFold(normalizeServerAddr(parts[0]), srvNorm) && strings.EqualFold(parts[1], pName) {
									continue
								}
								kept = append(kept, pRaw)
							}
							cfg.WaypointPins = append(kept, entry)
							saveClientSettings(settingsPath, cfg)
							ns.addChat(fmt.Sprintf("[PIN]: Saved %q at (%.1f, %.1f, %.1f)", pName, headPos.X, headPos.Y-1.0, headPos.Z))
						}
					case txt == "/quiet":
						qNow := !quietModeFlag.Load()
						quietModeFlag.Store(qNow)
						if qNow {
							ns.addChat("[QUIET]: Global chat suppressed (whispers, local, & system remain active).")
						} else {
							ns.addChat("[QUIET]: Global chat restored.")
						}
					case txt == "/copyprop":
						if lookedAt == nil || lookedAt.Kind != "prop" {
							ns.addChat("[COPYPROP]: Look directly at a prop within 8m first.")
						} else {
							ns.mu.RLock()
							srcPr, okPr := ns.props[lookedAt.ID]
							ns.mu.RUnlock()
							if okPr {
								copiedProp = &copiedPropSpec{
									Hash: srcPr.Hash, Text: srcPr.Text, Yaw: srcPr.Yaw, Pitch: srcPr.Pitch, Roll: srcPr.Roll, Scale: srcPr.Scale, AnimClip: srcPr.AnimClip,
								}
								ns.addChat(fmt.Sprintf("[COPYPROP]: Copied prop #%s (scale=%.2f)", srcPr.Hash[:8], srcPr.Scale))
							}
						}
					case txt == "/pasteprop":
						if copiedProp == nil {
							ns.addChat("[PASTEPROP]: Nothing copied yet. Look at a prop and run /copyprop.")
						} else if manifest.Rules.PlacementMode == "forbid" {
							sfx.Play(sfx.errorSnd, cfg.AmbientVol)
							ns.addChat("[PASTEPROP ERR]: Prop placement is disabled in this world.")
						} else {
							idBytes := make([]byte, 8)
							_, _ = rand.Read(idBytes)
							pid := hex.EncodeToString(idBytes)
							pPos := rl.NewVector3(headPos.X+forward.X*2.5, headPos.Y-1.65, headPos.Z+forward.Z*2.5)
							wp := &WorldProp{
								PropID: pid, Owner: kp.PubHex(), Hash: copiedProp.Hash, Text: copiedProp.Text,
								Pos: pPos, Yaw: copiedProp.Yaw, Pitch: copiedProp.Pitch, Roll: copiedProp.Roll, Scale: copiedProp.Scale, AnimClip: copiedProp.AnimClip,
							}
							ns.mu.Lock()
							ns.props[pid] = wp
							needReq := false
							if !ns.requested[copiedProp.Hash] {
								ns.requested[copiedProp.Hash] = true
								if _, err := os.Stat(filepath.Join(cacheDir, copiedProp.Hash+".glb")); err == nil {
									ns.readyModels = append(ns.readyModels, copiedProp.Hash)
								} else {
									needReq = true
								}
							}
							ns.mu.Unlock()
							if needReq {
								ns.sendJSON(WireMsg{Type: "REQ_ASSET", Hash: copiedProp.Hash})
							}
							ownedProps = append(ownedProps, pid)
							sfx.Play(sfx.placeSound, cfg.AmbientVol)
							ns.sendJSON(WireMsg{
								Type: "PROP_SPAWN", PropID: pid, Hash: copiedProp.Hash, Text: copiedProp.Text,
								Pos: []float32{pPos.X, pPos.Y, pPos.Z}, Yaw: copiedProp.Yaw, Pitch: copiedProp.Pitch, Roll: copiedProp.Roll, Scale: copiedProp.Scale, AnimClip: copiedProp.AnimClip,
							})
							ns.addChat("[PASTEPROP]: Pasted prop copy in front of you.")
						}
					case strings.HasPrefix(txt, "/tppin "):
						qPin := strings.TrimSpace(strings.TrimPrefix(txt, "/tppin "))
						srvNorm := normalizeServerAddr(activeServer)
						warped := false
						for _, pRaw := range cfg.WaypointPins {
							parts := strings.SplitN(pRaw, "|", 3)
							if len(parts) == 3 && strings.EqualFold(normalizeServerAddr(parts[0]), srvNorm) && strings.EqualFold(parts[1], qPin) {
								var px, py, pz float32
								if _, err := fmt.Sscanf(parts[2], "%f,%f,%f", &px, &py, &pz); err == nil {
									destPos := safeSpawnPosition(worldModel, rl.NewVector3(px, py+1.65, pz))
									curLook := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
									headPos = destPos
									cam.Position = destPos
									cam.Target = rl.Vector3Add(destPos, curLook)
									velY = 0
									warped = true
									activePinName = parts[1]
									ns.addChat(fmt.Sprintf("[TPPIN]: Warped to pin %q.", parts[1]))
								}
								break
							}
						}
						if !warped {
							sfx.Play(sfx.errorSnd, cfg.AmbientVol)
							ns.addChat("[TPPIN]: Pin not found on this world: " + qPin)
						}
					case strings.HasPrefix(txt, "/delpin ") || strings.HasPrefix(txt, "/unpin "):
						pName := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(txt, "/delpin "), "/unpin "))
						srvNorm := normalizeServerAddr(activeServer)
						var kept []string
						removed := 0
						for _, pRaw := range cfg.WaypointPins {
							parts := strings.SplitN(pRaw, "|", 3)
							if len(parts) == 3 && strings.EqualFold(normalizeServerAddr(parts[0]), srvNorm) && strings.EqualFold(parts[1], pName) {
								removed++
								if strings.EqualFold(activePinName, parts[1]) {
									activePinName = ""
								}
								continue
							}
							kept = append(kept, pRaw)
						}
						cfg.WaypointPins = kept
						saveClientSettings(settingsPath, cfg)
						ns.addChat(fmt.Sprintf("[PIN]: Removed %d pin(s) matching %q.", removed, pName))
					case strings.HasPrefix(txt, "/renamepin "):
						restPin := strings.TrimSpace(strings.TrimPrefix(txt, "/renamepin "))
						partsArg := strings.Fields(restPin)
						if len(partsArg) < 2 {
							ns.addChat("[PIN]: Usage: /renamepin <old_name> <new_name>")
						} else {
							oldN := partsArg[0]
							newN := sanitizeText(strings.Join(partsArg[1:], "_"), 18)
							srvNorm := normalizeServerAddr(activeServer)
							renamed := 0
							for i, pRaw := range cfg.WaypointPins {
								parts := strings.SplitN(pRaw, "|", 3)
								if len(parts) == 3 && strings.EqualFold(normalizeServerAddr(parts[0]), srvNorm) && strings.EqualFold(parts[1], oldN) {
									cfg.WaypointPins[i] = fmt.Sprintf("%s|%s|%s", parts[0], newN, parts[2])
									if strings.EqualFold(activePinName, parts[1]) {
										activePinName = newN
									}
									renamed++
								}
							}
							if renamed > 0 {
								saveClientSettings(settingsPath, cfg)
							}
							ns.addChat(fmt.Sprintf("[PIN]: Renamed %d pin(s) %q -> %q.", renamed, oldN, newN))
						}
					case txt == "/stack":
						if lookedAt == nil || lookedAt.Kind != "prop" {
							ns.addChat("[STACK]: Look directly at a prop within 8m to stack a copy on top.")
						} else {
							ns.mu.RLock()
							src, ok := ns.props[lookedAt.ID]
							ns.mu.RUnlock()
							if ok {
								idBytes := make([]byte, 8)
								_, _ = rand.Read(idBytes)
								pid := hex.EncodeToString(idBytes)
								yStep := float32(0.9) * clampFloat32(src.Scale, 0.25, 25.0)
								if m, hasM := models[src.Hash]; hasM && m.MeshCount > 0 {
									bb := rl.GetModelBoundingBox(m)
									if hDim := (bb.Max.Y - bb.Min.Y) * src.Scale; hDim > 0.05 {
										yStep = hDim
									}
								}
								newPos := rl.NewVector3(src.Pos.X, src.Pos.Y+yStep, src.Pos.Z)
								wp := &WorldProp{
									PropID: pid, Owner: kp.PubHex(), Hash: src.Hash, Text: src.Text,
									Pos: newPos, Yaw: src.Yaw, Pitch: src.Pitch, Roll: src.Roll, Scale: src.Scale, AnimClip: src.AnimClip,
								}
								ns.mu.Lock()
								ns.props[pid] = wp
								ns.mu.Unlock()
								ownedProps = append(ownedProps, pid)
								if len(ownedProps) > 16 {
									ownedProps = ownedProps[len(ownedProps)-16:]
								}
								sfx.Play(sfx.stackSound, cfg.AmbientVol)
								ns.sendJSON(WireMsg{
									Type: "PROP_SPAWN", PropID: pid, Hash: src.Hash, Text: src.Text,
									Pos: []float32{newPos.X, newPos.Y, newPos.Z}, Yaw: src.Yaw, Pitch: src.Pitch, Roll: src.Roll, Scale: src.Scale, AnimClip: src.AnimClip,
								})
								ns.addChat("[STACK]: Stacked copy at Y=" + fmt.Sprintf("%.2f", newPos.Y))
							}
						}
					case txt == "/sky" || strings.HasPrefix(txt, "/sky "):
						fields := strings.Fields(strings.TrimPrefix(txt, "/sky"))
						if len(fields) == 0 || strings.EqualFold(fields[0], "list") {
							allS := listAllSkyThemes(cfg)
							ns.addChat(fmt.Sprintf("[SKY]: Active=%s | Available: %s", strings.ToUpper(cfg.SkyTheme), strings.Join(allS, ", ")))
							ns.addChat("[SKY]: Custom usage: /sky add <name> <#RRGGBB> | /sky del <name> | /sky <#RRGGBB>")
						} else if strings.EqualFold(fields[0], "add") && len(fields) >= 3 {
							sName := sanitizeThemeName(fields[1])
							sHex := normalizeHexColor(fields[2])
							if sName == "" || sHex == "" {
								sfx.Play(sfx.errorSnd, cfg.AmbientVol)
								ns.addChat("[SKY ERR]: Usage: /sky add <name> <#RRGGBB> (e.g. /sky add twilight #141028)")
							} else {
								cfg.CustomSkies[sName] = sHex
								cfg.SkyTheme = sName
								saveClientSettings(settingsPath, cfg)
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat(fmt.Sprintf("[SKY]: Saved & applied custom sky %q (%s)", sName, sHex))
							}
						} else if (strings.EqualFold(fields[0], "del") || strings.EqualFold(fields[0], "rm")) && len(fields) >= 2 {
							sName := sanitizeThemeName(fields[1])
							if _, ok := cfg.CustomSkies[sName]; ok {
								delete(cfg.CustomSkies, sName)
								if strings.EqualFold(cfg.SkyTheme, sName) {
									cfg.SkyTheme = "void"
								}
								saveClientSettings(settingsPath, cfg)
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat("[SKY]: Deleted custom sky " + sName)
							} else {
								sfx.Play(sfx.errorSnd, cfg.AmbientVol)
								ns.addChat("[SKY ERR]: Custom sky not found: " + sName)
							}
						} else {
							skArg := strings.ToLower(strings.TrimSpace(fields[0]))
							_, isCustom := cfg.CustomSkies[skArg]
							if isCustom || isValidHexColor(skArg) || skArg == "void" || skArg == "dusk" || skArg == "amber" || skArg == "matrix" || skArg == "crimson" || skArg == "midnight" || skArg == "neon" {
								if isValidHexColor(skArg) {
									skArg = normalizeHexColor(skArg)
								}
								cfg.SkyTheme = skArg
								saveClientSettings(settingsPath, cfg)
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat("[SKY]: Backdrop preset set to " + strings.ToUpper(skArg))
							} else {
								sfx.Play(sfx.errorSnd, cfg.AmbientVol)
								ns.addChat("[SKY]: Unknown sky. Try /sky list or /sky add <name> <#RRGGBB>")
							}
						}
					case strings.HasPrefix(txt, "/ignore ") || strings.HasPrefix(txt, "/unignore "):
						isUn := strings.HasPrefix(txt, "/unignore ")
						q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(txt, "/unignore "), "/ignore ")))
						ns.mu.Lock()
						tPub, tNick := "", q
						if isValidHex64(q) {
							tPub = q
						} else {
							for pub, p := range ns.peers {
								if strings.HasPrefix(strings.ToLower(pub), q) || strings.EqualFold(p.Nick, q) {
									tPub, tNick = strings.ToLower(pub), p.Nick
									break
								}
							}
						}
						if isValidHex64(tPub) {
							if isUn {
								delete(ns.blockedPeers, tPub)
								delete(cfg.IgnoredPeers, tPub)
							} else {
								ns.blockedPeers[tPub] = true
								cfg.IgnoredPeers[tPub] = true
							}
							ns.mu.Unlock()
							saveClientSettings(settingsPath, cfg)
							if isUn {
								ns.addChat("[IGNORE]: Unignored " + tNick)
							} else {
								ns.addChat("[IGNORE]: Ignored " + tNick + " (saved to settings.toml)")
							}
						} else {
							ns.mu.Unlock()
							ns.addChat("[IGNORE]: Peer not found (pass nick or 64-char pubkey).")
						}
					case txt == "/theme" || strings.HasPrefix(txt, "/theme "):
						fields := strings.Fields(strings.TrimPrefix(txt, "/theme"))
						if len(fields) == 0 || strings.EqualFold(fields[0], "list") {
							allT := listAllHUDThemes(cfg)
							ns.addChat(fmt.Sprintf("[THEME]: Active=%s | Available: %s", strings.ToUpper(cfg.HUDTheme), strings.Join(allT, ", ")))
							ns.addChat("[THEME]: Custom usage: /theme add <name> <#RRGGBB> | /theme del <name> | /theme <#RRGGBB>")
						} else if strings.EqualFold(fields[0], "add") && len(fields) >= 3 {
							tName := sanitizeThemeName(fields[1])
							tHex := normalizeHexColor(fields[2])
							if tName == "" || tHex == "" {
								sfx.Play(sfx.errorSnd, cfg.AmbientVol)
								ns.addChat("[THEME ERR]: Usage: /theme add <name> <#RRGGBB> (e.g. /theme add sunset #ff6b35)")
							} else {
								cfg.CustomThemes[tName] = tHex
								cfg.HUDTheme = tName
								saveClientSettings(settingsPath, cfg)
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat(fmt.Sprintf("[THEME]: Saved & applied custom theme %q (%s)", tName, tHex))
							}
						} else if (strings.EqualFold(fields[0], "del") || strings.EqualFold(fields[0], "rm")) && len(fields) >= 2 {
							tName := sanitizeThemeName(fields[1])
							if _, ok := cfg.CustomThemes[tName]; ok {
								delete(cfg.CustomThemes, tName)
								if strings.EqualFold(cfg.HUDTheme, tName) {
									cfg.HUDTheme = "cyan"
								}
								saveClientSettings(settingsPath, cfg)
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat("[THEME]: Deleted custom theme " + tName)
							} else {
								sfx.Play(sfx.errorSnd, cfg.AmbientVol)
								ns.addChat("[THEME ERR]: Custom theme not found: " + tName)
							}
						} else {
							thArg := strings.ToLower(strings.TrimSpace(fields[0]))
							_, isCustom := cfg.CustomThemes[thArg]
							if isCustom || isValidHexColor(thArg) || thArg == "cyan" || thArg == "amber" || thArg == "crimson" || thArg == "emerald" || thArg == "violet" || thArg == "synthwave" {
								if isValidHexColor(thArg) {
									thArg = normalizeHexColor(thArg)
								}
								cfg.HUDTheme = thArg
								saveClientSettings(settingsPath, cfg)
								sfx.Play(sfx.equipSnd, cfg.AmbientVol)
								ns.addChat("[THEME]: HUD theme set to " + strings.ToUpper(thArg))
							} else {
								sfx.Play(sfx.errorSnd, cfg.AmbientVol)
								ns.addChat("[THEME]: Unknown theme. Try /theme list or /theme add <name> <#RRGGBB>")
							}
						}
					default:
						expanded := expandEmojiShortcodes(txt)
						ns.sendJSON(WireMsg{Type: "CHAT", Channel: "global", Text: expanded})
						ns.addChat(fmt.Sprintf("[%s]: %s", formatPeerTag(nick, kp.PubHex()), expanded))
					}
				}
				chatInput, chatMode = "", false
				rl.DisableCursor()
				cursorLocked = true
			} else if rl.IsKeyPressed(rl.KeyEscape) {
				chatInput, chatMode = "", false
				rl.DisableCursor()
				cursorLocked = true
			}
		}

		if luaScriptPath != "" && time.Since(lastLuaCheck) >= 2*time.Second {
			lastLuaCheck = time.Now()
			if st, err := os.Stat(luaScriptPath); err == nil && !st.ModTime().Equal(luaScriptMod) {
				luaScriptMod = st.ModTime()
				if lb, rErr := os.ReadFile(luaScriptPath); rErr == nil {
					if nextEnv := newLuaWorldEnv(string(lb), ns.addChat); nextEnv != nil {
						if luaEnv != nil {
							luaEnv.Close()
						}
						luaEnv = nextEnv
						ns.addChat("[WORLD]: Auto-reloaded modified world.lua")
					} else {
						ns.addChat("[WORLD ERR]: world.lua reload failed — keeping previous script")
					}
				}
			}
		}
		lookVec := rl.Vector3Normalize(rl.Vector3Subtract(cam.Target, cam.Position))
		if luaEnv != nil {
			ns.mu.RLock()
			pCnt := len(ns.peers)
			pMap := make(map[string]WorldProp, len(ns.props))
			for id, pr := range ns.props {
				pMap[id] = *pr
			}
			ns.mu.RUnlock()
			luaEnv.Tick(dt, headPos, spawn, pCnt, pMap)
			if tp, ok := luaEnv.TakeTeleport(); ok {
				delta := rl.Vector3Subtract(tp, headPos)
				headPos = tp
				cam.Position = rl.Vector3Add(cam.Position, delta)
				cam.Target = rl.Vector3Add(cam.Target, delta)
				velY = 0
			}
			for _, req := range luaEnv.TakeSounds() {
				worldSounds.Play(activeServer, req.File, req.Volume*cfg.AmbientVol)
			}
		}
		worldSounds.Pump()
		bodyYaw := float32(math.Atan2(float64(lookVec.X), float64(lookVec.Z)) * (180.0 / math.Pi))

		if (cfg.EnableFog || cfg.HorrorMode) && fogShader.ID > 0 {
			if fogColorLoc := rl.GetShaderLocation(fogShader, "fogColor"); fogColorLoc >= 0 {
				sc := resolveSkyColor(cfg)
				rl.SetShaderValue(fogShader, fogColorLoc, []float32{float32(sc.R) / 255.0, float32(sc.G) / 255.0, float32(sc.B) / 255.0, 1.0}, rl.ShaderUniformVec4)
			}
			if viewPosLoc >= 0 {
				rl.SetShaderValue(fogShader, viewPosLoc, []float32{cam.Position.X, cam.Position.Y, cam.Position.Z}, rl.ShaderUniformVec3)
			}
			if viewDirLoc >= 0 {
				rl.SetShaderValue(fogShader, viewDirLoc, []float32{lookVec.X, lookVec.Y, lookVec.Z}, rl.ShaderUniformVec3)
			}
			if horrorLoc >= 0 {
				hLvl := float32(0.0)
				if cfg.HorrorMode {
					flicker := float32(1.0)
					if math.Mod(rl.GetTime()*7.3, 11.0) > 10.65 {
						flicker = 0.25
					}
					hLvl = flicker
				}
				rl.SetShaderValue(fogShader, horrorLoc, []float32{hLvl}, rl.ShaderUniformFloat)
			}
		}

		if time.Since(lastSync) >= 35*time.Millisecond {
			lastSync = time.Now()
			txNick := nick
			if cfg.StatusTag != "" {
				txNick = "[" + cfg.StatusTag + "] " + txNick
			}
			if isAFK {
				txNick = "[AFK] " + txNick
			}
			ns.sendJSON(WireMsg{
				Type: "STATE", Nick: txNick,
				Pos: []float32{headPos.X, headPos.Y, headPos.Z}, Yaw: bodyYaw,
				AvatarHash: localAvHash, AnimClip: localActiveClip, Scale: cfg.AvatarScale,
			})
			ns.mu.Lock()
			connRef := ns.conn
			needPing := connRef != nil && (ns.lastPingSentAt.IsZero() || time.Since(ns.lastPingSentAt) >= 4*time.Second)
			if needPing {
				ns.lastPingSentAt = time.Now()
			}
			ns.mu.Unlock()
			if needPing && connRef != nil {
				go func(c *websocket.Conn) {
					ns.writeMu.Lock()
					_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
					_ = c.WriteMessage(websocket.PingMessage, []byte("r87"))
					ns.writeMu.Unlock()
				}(connRef)
			}
		}

		ns.mu.RLock()
		snapProps := make([]WorldProp, 0, len(ns.props))
		for _, pr := range ns.props {
			snapProps = append(snapProps, *pr)
		}
		snapPeers := make([]RemotePeer, 0, len(ns.peers))
		for _, p := range ns.peers {
			if time.Since(p.LastSeen) <= 12*time.Second && !ns.blockedPeers[p.PubKey] {
				snapPeers = append(snapPeers, *p)
			}
		}
		sort.Slice(snapPeers, func(i, j int) bool { return snapPeers[i].PubKey < snapPeers[j].PubKey })
		isConn := ns.connected
		rttMs := ns.lastrttMs
		isMuted := ns.muted
		lines := append([]ChatEntry(nil), ns.chatLog...)
		var activeDownloads []AssemblyProgress
		for h, asm := range ns.assemblies {
			activeDownloads = append(activeDownloads, AssemblyProgress{Hash: h, Received: len(asm.Chunks), Total: asm.Total})
		}
		ns.mu.RUnlock()

		type screenLabel struct {
			pos      rl.Vector2
			label    string
			speaking bool
			isPortal bool
		}
		var screenLabels []screenLabel

		skyCol := resolveSkyColor(cfg)
		if cfg.HorrorMode {
			skyCol = rl.NewColor(11, 2, 3, 255)
		}
		rl.BeginDrawing()
		rl.ClearBackground(skyCol)
		rl.BeginMode3D(cam)
		rl.DrawGrid(32, 1.0)
		rl.DrawModel(worldModel, rl.Vector3Zero(), 1.0, rl.White)

		pulse := float32(math.Sin(rl.GetTime()*3.0))*0.12 + 1.0
		for idx, portal := range manifest.Portals {
			if len(portal.Pos) != 3 || portal.URL == "" {
				continue
			}
			rad := portal.Radius
			if rad <= 0 {
				rad = 1.6
			}
			pPos := rl.NewVector3(portal.Pos[0], portal.Pos[1], portal.Pos[2])
			rl.DrawCircle3D(rl.NewVector3(pPos.X, pPos.Y+0.03, pPos.Z), rad*pulse, rl.NewVector3(1, 0, 0), 90, rl.SkyBlue)
			rl.DrawCircle3D(rl.NewVector3(pPos.X, pPos.Y+0.04, pPos.Z), rad*0.55, rl.NewVector3(1, 0, 0), 90, rl.Gold)
			rl.DrawCylinderWires(pPos, rad, rad, 2.6, 16, rl.Fade(rl.SkyBlue, 0.65))
			toPortal := rl.Vector3Subtract(pPos, cam.Position)
			dist := rl.Vector3Length(toPortal)
			if dist > 0.5 && dist < 80.0 && rl.Vector3DotProduct(lookVec, toPortal) > 0 {
				sp := rl.GetWorldToScreen(rl.NewVector3(pPos.X, pPos.Y+3.0, pPos.Z), cam)
				pName := portal.Name
				if pName == "" {
					pName = portal.URL
				}
				screenLabels = append(screenLabels, screenLabel{pos: sp, label: fmt.Sprintf("PORTAL #%d: %s (%.0fm)", idx+1, sanitizeText(pName, 24), dist), isPortal: true})
			}
		}

		activePortalURL, activePortalName := "", ""
		if !anyOverlay && !ghostActive {
			feetY := headPos.Y - 1.65
			for _, portal := range manifest.Portals {
				if len(portal.Pos) != 3 || strings.TrimSpace(portal.URL) == "" {
					continue
				}
				rad := portal.Radius
				if rad <= 0 {
					rad = 1.6
				}
				dx, dz := headPos.X-portal.Pos[0], headPos.Z-portal.Pos[2]
				if float32(math.Sqrt(float64(dx*dx+dz*dz))) <= rad && math.Abs(float64(feetY-portal.Pos[1])) <= 2.4 {
					activePortalURL = strings.TrimSpace(portal.URL)
					activePortalName = portal.Name
					if activePortalName == "" {
						activePortalName = activePortalURL
					}
					break
				}
			}
		}
		if activePortalURL != "" {
			if portalDwellURL == activePortalURL {
				portalDwellSec += dt
			} else {
				portalDwellURL = activePortalURL
				portalDwellName = activePortalName
				portalDwellSec = dt
			}
			if portalDwellSec >= 2.0 {
				sfx.Play(sfx.portalSound, cfg.AmbientVol)
				dest := portalDwellURL
				portalDwellURL = ""
				portalDwellSec = 0
				hopToServer(dest)
			}
		} else {
			portalDwellURL = ""
			portalDwellSec = 0
		}

		if (rl.IsKeyDown(rl.KeyV) && !chatMode) || showRangeRing {
			rl.DrawCircle3D(rl.NewVector3(headPos.X, headPos.Y-1.62, headPos.Z), 35.0, rl.NewVector3(1, 0, 0), 90, rl.Fade(rl.SkyBlue, 0.5))
		}

		if thirdPerson {
			feet := rl.NewVector3(headPos.X, headPos.Y-1.65, headPos.Z)
			if m, ok := models[localAvHash]; ok {
				met, hasM := metrics[localAvHash]
				if !hasM {
					met = computeModelMetrics(m)
					metrics[localAvHash] = met
				}
				poseModelAnimClip(m, anims[localAvHash], localActiveClip, 0)
				avSc := met.BaseScale * cfg.AvatarScale
				emYaw, emPitch, emRoll, emY := bodyYaw, float32(0), float32(0), float32(0)
				if emoteName != "" {
					tEm := rl.GetTime()
					switch emoteName {
					case "wave":
						emRoll = float32(math.Sin(tEm*9.0)) * 12.0
					case "nod":
						emPitch = float32(math.Sin(tEm*10.0)) * 14.0
					case "dance":
						emYaw += float32(math.Sin(tEm*6.0)) * 35.0
						emY = float32(math.Abs(math.Sin(tEm*6.0))) * 0.16
					case "sit":
						emY = -0.42
						emPitch = -8.0
					}
				}
				drawModelEuler(m, rl.NewVector3(feet.X, feet.Y+met.FeetOffsetY*avSc+emY, feet.Z), emYaw, emPitch, emRoll, avSc, rl.White)
			} else {
				rl.DrawCapsule(rl.NewVector3(feet.X, feet.Y+0.35, feet.Z), rl.NewVector3(feet.X, feet.Y+1.45, feet.Z), 0.35, 8, 8, rl.Lime)
			}
		}

		if ghostActive && len(propInv) > 0 {
			chosen := propInv[propIdx%len(propInv)]
			if m, ok := models[chosen.Hash]; ok {
				poseModelAnimClip(m, anims[chosen.Hash], ghostAnimClip, 0)
				drawModelEuler(m, ghostPos, ghostYaw, ghostPitchOff, ghostRollOff, ghostScale, rl.Fade(rl.Lime, 0.55))
			}
			rl.DrawCircle3D(ghostPos, 0.5, rl.NewVector3(1, 0, 0), 90, rl.Lime)
		}

		if lookedAt != nil {
			hlCol := rl.SkyBlue
			if lookedAt.CanDelete {
				hlCol = rl.Gold
			}
			rl.DrawBoundingBox(lookedAt.Box, hlCol)
		}

		tDraw := rl.GetTime()
		for _, pr := range snapProps {
			if cfg.BlockedHashes[strings.ToLower(pr.Hash)] {
				continue
			}
			dPos := pr.Pos
			dYaw := pr.Yaw
			if fx, ok := luaEnv.PropFX(pr.PropID); ok {
				if fx.Hidden {
					continue
				}
				if fx.HasPos {
					dPos = fx.Pos
				}
				if fx.HasYaw {
					dYaw = fx.Yaw
				}
			}
			lowLbl := strings.ToLower(pr.Text)
			if strings.Contains(lowLbl, "[spin]") {
				dYaw += float32(tDraw * 45.0)
			}
			if strings.Contains(lowLbl, "[bob]") {
				dPos.Y += float32(math.Sin(tDraw*2.5+float64(len(pr.PropID)))) * 0.14
			}
			isBeacon := strings.HasPrefix(strings.ToUpper(strings.TrimSpace(pr.Text)), "BEACON:") || strings.HasPrefix(strings.ToUpper(strings.TrimSpace(pr.Text)), "SIGNAL:")
			if isBeacon {
				pulseR := float32(1.2 + math.Mod(tDraw*1.8, 3.2))
				rl.DrawCircle3D(rl.NewVector3(dPos.X, dPos.Y+0.15, dPos.Z), pulseR, rl.NewVector3(1, 0, 0), 90, rl.Fade(rl.SkyBlue, 0.55))
				if rl.Vector3Distance(headPos, dPos) <= 6.0 && tDraw-lastBeaconPingAt >= 8.0 {
					lastBeaconPingAt = tDraw
					sfx.Play(sfx.beaconSound, cfg.AmbientVol*0.65)
				}
			}
			if m, ok := models[pr.Hash]; ok && m.MeshCount > 0 {
				poseModelAnimClip(m, anims[pr.Hash], pr.AnimClip, int32(len(pr.PropID)*7))
				drawModelEuler(m, dPos, dYaw, pr.Pitch, pr.Roll, pr.Scale, rl.White)
			} else {
				hBox := float32(0.8) * clampFloat32(pr.Scale, 0.25, 25.0)
				rl.DrawCubeWires(dPos, hBox, hBox, hBox, rl.Gold)
			}
			if ghostActive {
				rl.DrawSphereWires(pr.Pos, 0.22, 8, 8, rl.SkyBlue)
			}
			if lblTxt := strings.TrimSpace(pr.Text); lblTxt != "" {
				toProp := rl.Vector3Subtract(pr.Pos, cam.Position)
				pDist := rl.Vector3Length(toProp)
				if pDist > 0.6 && pDist <= 12.0 && rl.Vector3DotProduct(lookVec, toProp) > 0 {
					yTop := pr.Pos.Y + 0.95*clampFloat32(pr.Scale, 0.25, 25.0)
					sp := rl.GetWorldToScreen(rl.NewVector3(pr.Pos.X, yTop, pr.Pos.Z), cam)
					screenLabels = append(screenLabels, screenLabel{pos: sp, label: sanitizeText(lblTxt, 32)})
				}
			}
		}

		for _, p := range snapPeers {
			feet := rl.NewVector3(p.Pos.X, p.Pos.Y-1.65, p.Pos.Z)
			if cfg.BlockedHashes[strings.ToLower(p.AvatarHash)] {
				rl.DrawCapsule(rl.NewVector3(feet.X, feet.Y+0.35, feet.Z), rl.NewVector3(feet.X, feet.Y+1.45, feet.Z), 0.35, 8, 8, rl.SkyBlue)
			} else if m, ok := models[p.AvatarHash]; ok {
				met, hasM := metrics[p.AvatarHash]
				if !hasM {
					met = computeModelMetrics(m)
					metrics[p.AvatarHash] = met
				}
				poseModelAnimClip(m, anims[p.AvatarHash], p.AnimClip, int32(len(p.Nick)*11))
				uSc := clampFloat32(p.AvatarScale, 0.25, 4.0)
				pSc := met.BaseScale * uSc
				rl.DrawModelEx(m, rl.NewVector3(feet.X, feet.Y+met.FeetOffsetY*pSc, feet.Z), rl.NewVector3(0, 1, 0), p.Yaw, rl.NewVector3(pSc, pSc, pSc), rl.White)
			} else {
				rl.DrawCapsule(rl.NewVector3(feet.X, feet.Y+0.35, feet.Z), rl.NewVector3(feet.X, feet.Y+1.45, feet.Z), 0.35, 8, 8, rl.SkyBlue)
			}
			speaking := time.Since(p.Speaking) < 250*time.Millisecond
			if speaking {
				rl.DrawCircle3D(rl.NewVector3(feet.X, feet.Y+0.05, feet.Z), 0.65, rl.NewVector3(1, 0, 0), 90, rl.Lime)
			}
			if cfg.ShowTags {
				toPeer := rl.Vector3Subtract(p.Pos, cam.Position)
				dist := rl.Vector3Length(toPeer)
				if dist > 0.5 && dist < 45.0 && rl.Vector3DotProduct(lookVec, toPeer) > 0 {
					sp := rl.GetWorldToScreen(rl.NewVector3(p.Pos.X, p.Pos.Y+0.65, p.Pos.Z), cam)
					screenLabels = append(screenLabels, screenLabel{pos: sp, label: formatPeerTag(p.Nick, p.PubKey), speaking: speaking})
				}
			}
		}

		if cfg.ShowWaypoint {
			toSpawn := rl.Vector3Subtract(spawn, cam.Position)
			spawnDist := rl.Vector3Length(toSpawn)
			if spawnDist > 6.0 && rl.Vector3DotProduct(lookVec, toSpawn) > 0 {
				sp := rl.GetWorldToScreen(rl.NewVector3(spawn.X, spawn.Y+0.8, spawn.Z), cam)
				screenLabels = append(screenLabels, screenLabel{pos: sp, label: fmt.Sprintf("SPAWN (%.0fm)", spawnDist), isPortal: true})
			}
			for _, pinRaw := range cfg.WaypointPins {
				parts := strings.SplitN(pinRaw, "|", 3)
				if len(parts) != 3 || !strings.EqualFold(normalizeServerAddr(parts[0]), normalizeServerAddr(activeServer)) {
					continue
				}
				var px, py, pz float32
				if _, err := fmt.Sscanf(parts[2], "%f,%f,%f", &px, &py, &pz); err == nil {
					pVec := rl.NewVector3(px, py, pz)
					toPin := rl.Vector3Subtract(pVec, cam.Position)
					pDist := rl.Vector3Length(toPin)
					if pDist > 2.0 && rl.Vector3DotProduct(lookVec, toPin) > 0 {
						sp := rl.GetWorldToScreen(rl.NewVector3(px, py+0.6, pz), cam)
						screenLabels = append(screenLabels, screenLabel{pos: sp, label: fmt.Sprintf("PIN: %s (%.0fm)", sanitizeText(parts[1], 18), pDist), isPortal: true})
					}
				}
			}
		}
		if cfg.HorrorMode {
			tNow := rl.GetTime()
			if glitchRealmActive {
				if tNow >= glitchRealmUntil {
					glitchRealmActive = false
					retPos := safeSpawnPosition(worldModel, glitchReturnPos)
					headPos = retPos
					cam.Position = retPos
					cam.Target = rl.Vector3Add(retPos, lookVec)
					stalkerNextSpawn = tNow + 10.0
					ns.addChat("[GLITCH REALM]: Spit back out into reality.")
				} else {
					for gi := 0; gi < 18; gi++ {
						ang := float64(gi)*0.35 + tNow*1.4
						rad := float32(4.0 + float64(gi%4)*2.5)
						gPos := rl.NewVector3(
							headPos.X+float32(math.Cos(ang))*rad,
							(headPos.Y-1.2)+float32(math.Sin(tNow*3.0+float64(gi)))*1.8,
							headPos.Z+float32(math.Sin(ang))*rad,
						)
						gCol := rl.Lime
						if gi%3 == 1 {
							gCol = rl.Magenta
						} else if gi%3 == 2 {
							gCol = rl.Red
						}
						rl.DrawCubeWires(gPos, 0.9, 0.9, 0.9, gCol)
					}
				}
			} else {
				if !stalkerVisible && tNow >= stalkerNextSpawn {
					angle := float64(bodyYaw)*(math.Pi/180.0) + math.Pi + (math.Sin(tNow*3.1) * 0.65)
					dist := float32(11.0 + math.Mod(tNow*5.7, 6.0))
					stalkerPos = rl.NewVector3(headPos.X+float32(math.Sin(angle))*dist, headPos.Y-1.65, headPos.Z+float32(math.Cos(angle))*dist)
					stalkerVisible = true
					sfx.Play(sfx.horrorSting, cfg.AmbientVol*0.75)
				}
				if stalkerVisible {
					// Slowly creep toward the player while out of direct sight
					stepDir := rl.Vector3Normalize(rl.NewVector3(headPos.X-stalkerPos.X, 0, headPos.Z-stalkerPos.Z))
					stalkerPos = rl.Vector3Add(stalkerPos, rl.Vector3Scale(stepDir, 1.35*dt))
					toStalker := rl.Vector3Subtract(rl.NewVector3(stalkerPos.X, stalkerPos.Y+1.1, stalkerPos.Z), cam.Position)
					sDist := rl.Vector3Length(toStalker)
					dot := rl.Vector3DotProduct(lookVec, rl.Vector3Normalize(toStalker))
					if sDist <= 5.2 {
						stalkerVisible = false
						glitchRealmActive = true
						glitchRealmUntil = tNow + 8.0
						glitchReturnPos = headPos
						realmPos := rl.NewVector3(headPos.X, clampFloat32(headPos.Y+6.0, -20.0, 60.0), headPos.Z)
						headPos = realmPos
						velY = 0
						cam.Position = realmPos
						cam.Target = rl.Vector3Add(realmPos, lookVec)
						ns.addChatColor("[GLITCH REALM]: The shadow dragged you into a broken dimension!", rl.NewColor(255, 50, 140, 255))
						sfx.Play(sfx.glitchSnd, cfg.AmbientVol)
					} else if dot > 0.88 || sDist > 34.0 {
						stalkerVisible = false
						stalkerNextSpawn = tNow + 7.0 + math.Mod(tNow*3.7, 8.0)
					} else {
						shCol := rl.NewColor(8, 4, 6, 235)
						rl.DrawCube(rl.NewVector3(stalkerPos.X, stalkerPos.Y+1.05, stalkerPos.Z), 0.42, 2.1, 0.24, shCol)
						rl.DrawSphere(rl.NewVector3(stalkerPos.X, stalkerPos.Y+2.28, stalkerPos.Z), 0.18, shCol)
						toPlayer := rl.Vector3Normalize(rl.Vector3Subtract(headPos, stalkerPos))
						eyeL := rl.NewVector3(stalkerPos.X+toPlayer.X*0.16-toPlayer.Z*0.07, stalkerPos.Y+2.30, stalkerPos.Z+toPlayer.Z*0.16+toPlayer.X*0.07)
						eyeR := rl.NewVector3(stalkerPos.X+toPlayer.X*0.16+toPlayer.Z*0.07, stalkerPos.Y+2.30, stalkerPos.Z+toPlayer.Z*0.16-toPlayer.X*0.07)
						rl.DrawSphere(eyeL, 0.025, rl.Red)
						rl.DrawSphere(eyeR, 0.025, rl.Red)
					}
				}
			}
			for mi := 0; mi < 14; mi++ {
				ang := float64(mi)*0.45 + tNow*0.5
				mRad := float32(3.0 + float64(mi%5)*2.2)
				mPos := rl.NewVector3(
					headPos.X+float32(math.Cos(ang))*mRad,
					(headPos.Y-0.6)+float32(math.Sin(tNow*1.7+float64(mi)))*1.4,
					headPos.Z+float32(math.Sin(ang))*mRad,
				)
				rl.DrawPoint3D(mPos, rl.Fade(rl.Red, 0.7))
			}
		}
		rl.EndMode3D()
		if cfg.HorrorMode {
			rl.DrawRectangleGradientV(0, 0, sw, 90, rl.NewColor(35, 0, 4, 150), rl.Blank)
			rl.DrawRectangleGradientV(0, sh-90, sw, 90, rl.Blank, rl.NewColor(35, 0, 4, 150))
			for sy := int32(0); sy < sh; sy += 4 {
				rl.DrawLine(0, sy, sw, sy, rl.NewColor(0, 0, 0, 38))
			}
			if glitchRealmActive {
				for gb := 0; gb < 7; gb++ {
					gy := int32(math.Mod(rl.GetTime()*310.0+float64(gb*97), float64(sh)))
					gShift := int32(math.Sin(rl.GetTime()*45.0+float64(gb*3)) * 36.0)
					barCol := rl.NewColor(255, 40, 160, 120)
					if gb%2 == 1 {
						barCol = rl.NewColor(40, 255, 160, 120)
					}
					rl.DrawRectangle(gShift, gy, sw, 6, barCol)
				}
				drawUITextShadow(fmt.Sprintf("GLITCH REALM // %.1fs", math.Max(0, glitchRealmUntil-rl.GetTime())), sw/2-115, 22, 18, rl.NewColor(255, 65, 175, 235))
			} else if int(rl.GetTime()*13.0)%47 == 0 {
				drawUITextShadow("SIGNAL LOST // DON'T LOOK BEHIND YOU", sw/2-170, sh/2-60, 18, rl.NewColor(240, 40, 60, 210))
			}
		}

		for _, sl := range screenLabels {
			if sl.pos.X < 0 || sl.pos.X > float32(sw) || sl.pos.Y < 0 || sl.pos.Y > float32(sh) {
				continue
			}
			txt := sl.label
			borderCol, txtCol := rl.NewColor(70, 130, 180, 190), rl.RayWhite
			if sl.isPortal {
				borderCol, txtCol = rl.SkyBlue, rl.SkyBlue
			} else if sl.speaking {
				txt = "[MIC] " + txt
				borderCol, txtCol = rl.Lime, rl.Lime
			}
			tw := uiTextWidth(txt, 16)
			bx, by := int32(sl.pos.X)-tw/2-10, int32(sl.pos.Y)-13
			pill := rl.NewRectangle(float32(bx), float32(by), float32(tw+20), 26)
			rl.DrawRectangleRounded(pill, 0.4, 8, rl.NewColor(10, 14, 24, 220))
			rl.DrawRectangleRoundedLinesEx(pill, 0.4, 8, 1.2, borderCol)
			drawUITextShadow(txt, bx+10, by+5, 16, txtCol)
		}

		if cfg.ShowCross && cursorLocked && !anyOverlay {
			cx, cy := sw/2, sh/2
			crossCol := rl.Fade(rl.RayWhite, 0.55)
			if lookedAt != nil {
				crossCol = rl.Gold
			}
			rl.DrawLine(cx-7, cy, cx+7, cy, crossCol)
			rl.DrawLine(cx, cy-7, cx, cy+7, crossCol)
			if lookedAt != nil {
				w1, w2 := uiTextWidth(lookedAt.Label, 16), uiTextWidth(lookedAt.SubLabel, 14)
				boxW := w1
				if w2 > boxW {
					boxW = w2
				}
				boxW += 24
				bx, by := cx-boxW/2, cy+18
				drawGlassPanel(bx, by, boxW, 48, rl.SkyBlue, 230)
				drawUITextShadow(lookedAt.Label, bx+12, by+6, 16, rl.NewColor(125, 211, 252, 255))
				drawUIText(lookedAt.SubLabel, bx+12, by+26, 14, rl.NewColor(215, 224, 238, 255))
			}
		}

		connDot, connLabel := rl.Red, "OFFLINE"
		if isConn {
			connDot, connLabel = rl.Lime, "ONLINE ("+activeServer+")"
		}
		headerLine := fmt.Sprintf("%s  -  %s  -  %s", connLabel, manifest.World.Title, formatPeerTag(nick, kp.PubHex()))
		modeBadge := "WALK"
		if !walkMode && thirdPerson {
			modeBadge = "FLY 3P"
		} else if !walkMode {
			modeBadge = "FLY"
		} else if thirdPerson {
			modeBadge = "WALK 3P"
		}
		animTag := ""
		if aSet, ok := anims[localAvHash]; ok && len(aSet.Anims) > 0 {
			if localManualClip >= 0 {
				animTag = fmt.Sprintf("  -  Anim: %d/%d", localActiveClip+1, len(aSet.Anims))
			} else {
				animTag = fmt.Sprintf("  -  Anim: Auto(%d)", len(aSet.Anims))
			}
		}
		pingTag := ""
		if isConn && rttMs > 0 {
			pingTag = fmt.Sprintf("  -  Ping: %dms", rttMs)
		}
		statsLine := fmt.Sprintf("FPS: %d%s  -  Mode: %s%s  -  Peers: %d  -  Props: %d", rl.GetFPS(), pingTag, modeBadge, animTag, len(snapPeers), len(snapProps))

		hudAccent := resolveHUDAccentColor(cfg)
		hudW := uiTextWidth(headerLine, 17) + 46
		if w2 := uiTextWidth(statsLine, 15) + 28; w2 > hudW {
			hudW = w2
		}
		if hudW < 420 {
			hudW = 420
		}
		if hudW > sw-280 {
			hudW = sw - 280
		}
		hudH := int32(68)
		if ghostActive {
			hudH = 92
		}
		drawGlassPanel(14, 14, hudW, hudH, hudAccent, 228)
		rl.DrawCircle(30, 29, 5, connDot)
		drawUITextShadow(truncateToWidth(headerLine, 17, hudW-42), 42, 20, 17, rl.RayWhite)
		drawUIText(truncateToWidth(statsLine, 15, hudW-28), 26, 46, 15, rl.LightGray)
		if ghostActive && len(propInv) > 0 {
			chosen := propInv[propIdx%len(propInv)]
			modeLbl := "BUILD"
			if editPropID != "" {
				modeLbl = "MOVE"
			}
			normYaw := math.Mod(float64(ghostYaw)+3600.0, 360.0)
			bTxt := fmt.Sprintf("%s: %s  |  Pos:(%.1f,%.1f,%.1f)  |  Y/P/R:%.0f/%.0f/%.0f  |  Snap[B]:%v  |  %.2fx  |  [0]Level [P]Place",
				modeLbl, chosen.Name, ghostPos.X, ghostPos.Y, ghostPos.Z, normYaw, ghostPitchOff, ghostRollOff, snapToGrid, ghostScale)
			drawUIText(truncateToWidth(bTxt, 14, hudW-28), 26, 68, 14, rl.Lime)
		}
		nearestHint := ""
		bestPeerD := float32(1e9)
		bestPeerLbl := ""
		for _, p := range snapPeers {
			d := rl.Vector3Distance(headPos, p.Pos)
			if d < bestPeerD {
				bestPeerD = d
				bestPeerLbl = formatPeerTag(p.Nick, p.PubKey)
			}
		}
		if bestPeerLbl != "" {
			nearestHint = fmt.Sprintf("Nearest Peer: %s (%.1fm)", bestPeerLbl, bestPeerD)
		} else if cfg.ShowWaypoint {
			srvNorm := normalizeServerAddr(activeServer)
			for _, pinRaw := range cfg.WaypointPins {
				parts := strings.SplitN(pinRaw, "|", 3)
				if len(parts) == 3 && strings.EqualFold(normalizeServerAddr(parts[0]), srvNorm) && activePinName != "" && strings.EqualFold(parts[1], activePinName) {
					var px, py, pz float32
					if _, err := fmt.Sscanf(parts[2], "%f,%f,%f", &px, &py, &pz); err == nil {
						dx := px - headPos.X
						dz := pz - headPos.Z
						dPin := float32(math.Hypot(float64(dx), float64(dz)))
						flatFwd := rl.Vector3Normalize(rl.NewVector3(lookVec.X, 0, lookVec.Z))
						flatRight := rl.Vector3Normalize(rl.NewVector3(-flatFwd.Z, 0, flatFwd.X))
						var toDir rl.Vector3
						if dPin > 0.01 {
							toDir = rl.NewVector3(dx/dPin, 0, dz/dPin)
						}
						fwdDot := rl.Vector3DotProduct(flatFwd, toDir)
						sideDot := rl.Vector3DotProduct(flatRight, toDir)
						arrow := "^"
						if fwdDot < -0.35 {
							arrow = "v"
						} else if sideDot > 0.35 {
							arrow = ">"
						} else if sideDot < -0.35 {
							arrow = "<"
						}
						nearestHint = fmt.Sprintf("Pin %s [%s]: %.1fm", sanitizeText(parts[1], 14), arrow, dPin)
					}
					break
				}
			}
			srvNorm = normalizeServerAddr(activeServer)
			for _, pinRaw := range cfg.WaypointPins {
				parts := strings.SplitN(pinRaw, "|", 3)
				if len(parts) == 3 && strings.EqualFold(normalizeServerAddr(parts[0]), srvNorm) {
					var px, py, pz float32
					if _, err := fmt.Sscanf(parts[2], "%f,%f,%f", &px, &py, &pz); err == nil {
						d := rl.Vector3Distance(headPos, rl.NewVector3(px, py, pz))
						if d < bestPeerD {
							bestPeerD = d
							nearestHint = fmt.Sprintf("Pin %s: %.1fm", sanitizeText(parts[1], 14), d)
						}
					}
				}
			}
		}
		if nearestHint != "" {
			nhW := uiTextWidth(nearestHint, 13) + 20
			drawGlassPanel(sw-nhW-14, 186, nhW, 24, hudAccent, 215)
			drawUIText(nearestHint, sw-nhW-4, 191, 13, rl.LightGray)
		}
		if luaEnv != nil && luaEnv.hudBanner != "" {
			luaY := int32(14) + hudH + 8
			lw := uiTextWidth(luaEnv.hudBanner, 14) + 24
			if lw < 240 {
				lw = 240
			}
			drawGlassPanel(14, luaY, lw, 28, rl.NewColor(168, 85, 247, 255), 220)
			drawUIText(luaEnv.hudBanner, 26, luaY+6, 14, rl.NewColor(216, 180, 254, 255))
		}
		if portalDwellURL != "" && portalDwellSec > 0 {
			pw := int32(360)
			px, py := (sw-pw)/2, sh/2+76
			drawGlassPanel(px, py, pw, 52, rl.SkyBlue, 240)
			drawUITextShadow("WARPING TO: "+truncateToWidth(portalDwellName, 16, pw-24), px+14, py+8, 16, rl.SkyBlue)
			pct := clampFloat32(portalDwellSec/2.0, 0, 1)
			rl.DrawRectangleRounded(rl.NewRectangle(float32(px+14), float32(py+34), float32(pw-28)*pct, 8), 0.5, 4, rl.Lime)
		}

		if rl.IsKeyDown(rl.KeyV) && !chatMode {
			lbl := "MIC LIVE  -  35m SPATIAL TX"
			bw := uiTextWidth(lbl, 15) + 24
			drawKeyBadge(lbl, sw-bw-14, 14, 15, rl.Lime, rl.NewColor(18, 44, 26, 230), rl.Lime)
		} else if isMuted {
			lbl := "VOICE MUTED  [M]"
			bw := uiTextWidth(lbl, 15) + 24
			drawKeyBadge(lbl, sw-bw-14, 14, 15, rl.NewColor(255, 115, 115, 255), rl.NewColor(52, 18, 22, 230), rl.Red)
		} else if !cursorLocked && !anyOverlay {
			lbl := "CLICK WINDOW TO LOOK"
			bw := uiTextWidth(lbl, 15) + 24
			drawKeyBadge(lbl, sw-bw-14, 14, 15, rl.Gold, rl.NewColor(36, 30, 16, 230), rl.Gold)
		}

		if cfg.ShowRadar {
			drawMiniRadar(sw-84, 114, 64, cam, lookVec, ns, manifest.Portals)
		}

		if len(activeDownloads) > 0 {
			dlY := int32(194)
			for i, dl := range activeDownloads {
				if i >= 3 || dl.Total <= 0 {
					continue
				}
				pct := clampFloat32(float32(dl.Received)/float32(dl.Total), 0, 1)
				bw := int32(190)
				bx := sw - bw - 14
				drawGlassPanel(bx, dlY, bw, 36, rl.SkyBlue, 230)
				rl.DrawRectangleRounded(rl.NewRectangle(float32(bx+8), float32(dlY+24), float32(bw-16)*pct, 6), 0.5, 4, rl.SkyBlue)
				drawUIText(fmt.Sprintf("DL %s.. %d/%d", dl.Hash[:6], dl.Received, dl.Total), bx+10, dlY+5, 13, rl.RayWhite)
				dlY += 40
			}
		}

		chatBoxW := int32(640)
		if sw-32 < chatBoxW {
			chatBoxW = sw - 32
		}
		var wrapped []ChatEntry
		for _, entry := range lines {
			for _, seg := range wrapChatLine(entry.Text, 16, chatBoxW-24) {
				wrapped = append(wrapped, ChatEntry{Text: seg, Color: entry.Color})
			}
		}
		if len(wrapped) > 9 {
			wrapped = wrapped[len(wrapped)-9:]
		}
		if len(wrapped) > 0 || chatMode {
			hdrH := int32(0)
			if chatMode {
				hdrH = 24
			}
			bodyH := int32(len(wrapped))*21 + 16
			if bodyH < 36 {
				bodyH = 36
			}
			panelH := hdrH + bodyH
			panelY := sh - 48 - panelH
			accent := hudAccent
			drawGlassPanel(14, panelY, chatBoxW, panelH, accent, 218)
			if chatMode {
				drawUIText("COMMS  -  /help /connect /exportworld /nick /say /me /clearmyprops", 26, panelY+5, 13, rl.NewColor(125, 211, 252, 255))
			}
			cy := panelY + hdrH + 8
			for _, wl := range wrapped {
				drawUIText(wl.Text, 26, cy, 16, wl.Color)
				cy += 21
			}
		}

		if chatMode {
			inY := sh - 42
			drawGlassPanel(14, inY, chatBoxW, 32, hudAccent, 245)
			cursorBlink := "|"
			if int(rl.GetTime()*2.2)%2 == 1 {
				cursorBlink = " "
			}
			drawUIText(fitInputTail("> ", chatInput, cursorBlink, 17, chatBoxW-24), 24, inY+7, 17, rl.NewColor(165, 243, 252, 255))
		} else {
			hintTxt := "[I] Inventory  -  [G] Build  -  [C] 3rd-Person  -  [F] Walk/Fly  -  [T] Chat  -  [V] Voice  -  [Tab] Server  -  [F1] Help  -  [F2] Settings"
			dockW := uiTextWidth(hintTxt, 14) + 24
			drawGlassPanel(14, sh-36, dockW, 26, hudAccent, 215)
			drawUIText(hintTxt, 26, sh-30, 14, rl.NewColor(188, 202, 224, 240))
		}

		if invOpen {
			drawModalBackdrop(sw, sh)
			mw, mh := int32(900), int32(460)
			mx, my := (sw-mw)/2, (sh-mh)/2
			drawGlassPanel(mx, my, mw, mh, hudAccent, 248)
			drawUITextShadow("REKTOR87 INVENTORY & SIGNED TRANSFERS", mx+24, my+18, 19, rl.SkyBlue)
			pCol, aCol := rl.Gray, rl.Gray
			activeList := propInv
			if invTab == "prop" {
				pCol = rl.Lime
			} else {
				aCol = rl.Lime
				activeList = avatarInv
			}
			drawUIText(fmt.Sprintf("[1] Props (%d)", len(propInv)), mx+24, my+50, 17, pCol)
			drawUIText(fmt.Sprintf("[2] Avatars (%d)", len(avatarInv)), mx+190, my+50, 17, aCol)

			if len(activeList) > 0 && invPreviewRT.ID > 0 {
				sel := activeList[invCursor%len(activeList)]
				px, py, pw, ph := mx+mw-286, my+68, int32(260), int32(260)
				rl.BeginTextureMode(invPreviewRT)
				rl.ClearBackground(rl.NewColor(16, 22, 34, 255))
				if mod, ok := models[sel.Hash]; ok && mod.MeshCount > 0 {
					bb := rl.GetModelBoundingBox(mod)
					cx, cy, cz := (bb.Min.X+bb.Max.X)*0.5, (bb.Min.Y+bb.Max.Y)*0.5, (bb.Min.Z+bb.Max.Z)*0.5
					maxDim := float32(math.Max(float64(bb.Max.X-bb.Min.X), math.Max(float64(bb.Max.Y-bb.Min.Y), float64(bb.Max.Z-bb.Min.Z))))
					if maxDim < 0.25 {
						maxDim = 1.5
					}
					prevCam := rl.Camera3D{Position: rl.NewVector3(0, maxDim*0.35, maxDim*1.85), Target: rl.Vector3Zero(), Up: rl.NewVector3(0, 1, 0), Fovy: 45, Projection: rl.CameraPerspective}
					if cfg.EnableFog {
						setModelFog(mod, false)
					}
					rl.BeginMode3D(prevCam)
					rl.DrawGrid(6, maxDim*0.35)
					rl.DrawModelEx(mod, rl.NewVector3(-cx, -cy, -cz), rl.NewVector3(0, 1, 0), float32(math.Mod(rl.GetTime()*42.0, 360.0)), rl.NewVector3(1, 1, 1), rl.White)
					rl.EndMode3D()
					if cfg.EnableFog {
						setModelFog(mod, true)
					}
				}
				rl.EndTextureMode()
				rl.DrawTexturePro(invPreviewRT.Texture, rl.NewRectangle(0, 0, float32(invPreviewRT.Texture.Width), -float32(invPreviewRT.Texture.Height)), rl.NewRectangle(float32(px), float32(py), float32(pw), float32(ph)), rl.Vector2Zero(), 0, rl.White)
				rl.DrawRectangleLines(px, py, pw, ph, rl.SkyBlue)
				drawUIText(truncateToWidth(sel.Name, 14, pw), px, py+ph+8, 14, rl.SkyBlue)
				clipCnt := 0
				if aSet, ok := anims[sel.Hash]; ok {
					clipCnt = len(aSet.Anims)
				}
				metaLine := fmt.Sprintf("SHA: %s.. | Clips: %d", sel.Hash[:10], clipCnt)
				if sel.HasBounds {
					metaLine = fmt.Sprintf("%.1fx%.1fx%.1fm | Clips: %d", sel.Bounds[0], sel.Bounds[1], sel.Bounds[2], clipCnt)
				}
				drawUIText(truncateToWidth(metaLine, 13, pw), px, py+ph+28, 13, rl.Gray)
			}

			if transferModalOpen && len(activeList) > 0 {
				chosen := activeList[invCursor%len(activeList)]
				drawUIText("TRANSFER: "+chosen.Name, mx+24, my+90, 18, rl.Gold)
				lockTxt := "VENDOR-LOCKED (No resale)"
				if transferAllowResale {
					lockTxt = "TRANSFERABLE (Resale allowed)"
				}
				drawUIText("[L] Mode: "+lockTxt, mx+24, my+120, 16, rl.SkyBlue)
				if len(snapPeers) == 0 {
					drawUIText("No other online peers available to trade with.", mx+24, my+160, 16, rl.LightGray)
				} else {
					for i, p := range snapPeers {
						pref, col := "   ", rl.RayWhite
						if i == transferPeerCursor%len(snapPeers) {
							pref, col = "-> ", rl.Gold
						}
						drawUIText(pref+formatPeerTag(p.Nick, p.PubKey), mx+24, my+int32(160+i*28), 16, col)
					}
				}
				drawUIText("[Up/Dn] Peer  -  [L] Resale Toggle  -  [Enter] Sign & Send  -  [Esc] Back", mx+24, my+mh-34, 14, rl.Gray)
			} else {
				maxVis := 9
				if len(activeList)-invScrollOffset < maxVis {
					maxVis = len(activeList) - invScrollOffset
				}
				if invScrollOffset < 0 {
					invScrollOffset = 0
				}
				for vi := 0; vi < maxVis; vi++ {
					idxItem := invScrollOffset + vi
					it := activeList[idxItem]
					pref, col := "   ", rl.RayWhite
					if idxItem == invCursor%len(activeList) {
						pref, col = "-> ", rl.Gold
					}
					eq := ""
					if invTab == "avatar" && it.Hash == localAvHash {
						eq = " [EQUIPPED]"
					}
					lockTag := ""
					if it.IsCreator && cfg.CreatorLocks[strings.ToLower(it.Hash)] {
						lockTag = " [LOCKED-BY-YOU]"
					}
					row := fmt.Sprintf("%s%s (%s) [%s]%s%s%s", pref, it.Name, it.Hash[:6], formatByteSize(it.SizeBytes), it.StatusTag, lockTag, eq)
					drawUIText(truncateToWidth(row, 15, mw-330), mx+24, my+int32(90+vi*32), 15, col)
				}
				drawUIText("[Up/Dn] Sel  -  [Enter] Equip  -  [L] Lock/Unlock  -  [U] Upload  -  [F] Dup  -  [X] Hash  -  [R] Send  -  [D] Del", mx+24, my+mh-34, 14, rl.Gray)
			}
		}

		if settingsOpen {
			drawModalBackdrop(sw, sh)
			mw, mh := int32(560), int32(500)
			mx, my := (sw-mw)/2, (sh-mh)/2
			drawGlassPanel(mx, my, mw, mh, hudAccent, 248)
			drawUITextShadow("REKTOR87 CLIENT SETTINGS", mx+24, my+18, 19, rl.SkyBlue)
			for i, line := range []string{
				fmt.Sprintf("Field of View (FOV) : %.0f deg", cfg.FOV),
				fmt.Sprintf("Mouse Sensitivity   : %.4f", cfg.MouseSens),
				fmt.Sprintf("Voice Volume        : %.0f%%", cfg.VoiceVolume*100),
				fmt.Sprintf("Ambient Radio Vol   : %.0f%%", cfg.AmbientVol*100),
				fmt.Sprintf("3rd-Person Av Scale : %.2fx", cfg.AvatarScale),
				fmt.Sprintf("Mini-Radar HUD      : %v", cfg.ShowRadar),
				fmt.Sprintf("3D Nameplates       : %v", cfg.ShowTags),
				fmt.Sprintf("Center Crosshair    : %v", cfg.ShowCross),
				fmt.Sprintf("Depth Fog & Lighting: %v", cfg.EnableFog),
				fmt.Sprintf("Solid Prop Collision: %v", cfg.PropCollision),
				fmt.Sprintf("Horror Mode (Haunted): %v", cfg.HorrorMode),
				fmt.Sprintf("HUD Accent Theme    : %s", strings.ToUpper(cfg.HUDTheme)),
				fmt.Sprintf("Sky Backdrop Preset : %s", strings.ToUpper(cfg.SkyTheme)),
			} {
				pref, col := "   ", rl.RayWhite
				if i == settingsCursor {
					pref, col = "-> ", rl.Gold
				}
				drawUIText(pref+line, mx+24, my+int32(62+i*34), 17, col)
			}
			drawUIText("[Up/Dn] Select  -  [Left/Right] Adjust  -  [F2 / Esc] Close", mx+24, my+mh-34, 14, rl.Gray)
		}

		if peersOpen {
			drawModalBackdrop(sw, sh)
			mw, mh := int32(620), int32(360)
			mx, my := (sw-mw)/2, (sh-mh)/2
			drawGlassPanel(mx, my, mw, mh, hudAccent, 248)
			drawUITextShadow("ONLINE PEERS IN DEDICATED WORLD", mx+24, my+18, 19, rl.SkyBlue)
			if len(snapPeers) == 0 {
				drawUIText("No other peers currently connected.", mx+24, my+70, 17, rl.LightGray)
			} else {
				for i, p := range snapPeers {
					pref, col := "   ", rl.RayWhite
					if i == peerCursor%len(snapPeers) {
						pref, col = "-> ", rl.Gold
					}
					dist := rl.Vector3Distance(cam.Position, p.Pos)
					drawUIText(fmt.Sprintf("%s%s (%s...) - %.1fm", pref, formatPeerTag(p.Nick, p.PubKey), p.PubKey[:12], dist), mx+24, my+int32(62+i*30), 17, col)
				}
			}
			drawUIText("[Up/Dn] Select  -  [Enter] Warp To  -  [B] Block/Mute  -  [F3 / Esc] Close", mx+24, my+mh-34, 14, rl.Gray)
		}

		if serverModalOpen {
			drawModalBackdrop(sw, sh)
			mw, mh := int32(760), int32(430)
			mx, my := (sw-mw)/2, (sh-mh)/2
			drawGlassPanel(mx, my, mw, mh, hudAccent, 248)
			drawUITextShadow("WORLDS", mx+24, my+18, 21, rl.SkyBlue)
			dirMu.RLock()
			dirSnap := append([]DirectoryEntry(nil), dirWorlds...)
			dirMu.RUnlock()
			dirStatus := fmt.Sprintf("%d found", len(dirSnap))
			if dirLoading.Load() {
				dirStatus = "searching..."
			}
			drawUIText(dirStatus, mx+mw-24-uiTextWidth(dirStatus, 14), my+23, 14, rl.Gray)

			// Address box: what Enter connects to.
			drawGlassPanel(mx+24, my+54, mw-48, 36, rl.Lime, 240)
			drawUIText(truncateToWidth(serverInput, 18, mw-90)+"_", mx+36, my+63, 18, rl.Lime)

			// Table: world | players | building | address.
			colWorld, colPlayers, colMode, colAddr := mx+52, mx+320, mx+420, mx+520
			headY := my + 108
			drawUIText("WORLD", colWorld, headY, 13, rl.Gray)
			drawUIText("PLAYERS", colPlayers, headY, 13, rl.Gray)
			drawUIText("BUILDING", colMode, headY, 13, rl.Gray)
			drawUIText("ADDRESS", colAddr, headY, 13, rl.Gray)
			rl.DrawRectangle(mx+24, headY+20, mw-48, 1, rl.NewColor(120, 140, 170, 90))

			const dirRows, dirRowH = 8, 30
			rowsY := headY + 28
			if len(dirSnap) == 0 {
				if !dirLoading.Load() {
					drawUIText("No worlds listed yet. Type an address above and press Enter.", mx+36, rowsY+8, 15, rl.Gray)
				}
			} else {
				sel := dirCursor % len(dirSnap)
				first := 0
				if sel >= dirRows {
					first = sel - dirRows + 1
				}
				for row := 0; row < dirRows && first+row < len(dirSnap); row++ {
					i := first + row
					dw := dirSnap[i]
					y := rowsY + int32(row*dirRowH)
					col := rl.RayWhite
					if dw.Offline {
						col = rl.Gray
					}
					if i == sel {
						rl.DrawRectangle(mx+24, y-3, mw-48, dirRowH-4, rl.NewColor(hudAccent.R, hudAccent.G, hudAccent.B, 55))
						rl.DrawRectangle(mx+24, y-3, 3, dirRowH-4, hudAccent)
						if !dw.Offline {
							col = rl.Gold
						}
					}
					if dw.Saved {
						drawUIText("*", mx+34, y+2, 16, rl.Gold)
					}
					players, mode := directoryPlayersText(dw), directoryModeText(dw)
					drawUIText(truncateToWidth(dw.Title, 16, colPlayers-colWorld-14), colWorld, y+2, 16, col)
					drawUIText(players, colPlayers, y+2, 16, col)
					drawUIText(mode, colMode, y+2, 16, col)
					drawUIText(truncateToWidth(dw.WorldURL, 14, mx+mw-28-colAddr), colAddr, y+3, 14, rl.LightGray)
				}
				if len(dirSnap) > dirRows {
					more := fmt.Sprintf("%d-%d of %d", first+1, first+dirRows, len(dirSnap))
					drawUIText(more, mx+mw-24-uiTextWidth(more, 13), rowsY+int32(dirRows*dirRowH)+2, 13, rl.Gray)
				}
			}
			drawUIText("* bookmarked (/fav)", mx+24, my+mh-56, 13, rl.Gray)
			drawUIText("[Up/Down] Pick   [Enter] Join   [Ctrl+V] Paste   [Esc] Close", mx+24, my+mh-34, 14, rl.Gold)
		}

		if pendingDrop == nil {
			ns.mu.RLock()
			var offer *IncomingTransfer
			if len(ns.incomingXfers) > 0 {
				offer = ns.incomingXfers[0]
			}
			ns.mu.RUnlock()
			if offer != nil {
				drawModalBackdrop(sw, sh)
				mw, mh := int32(640), int32(210)
				mx, my := (sw-mw)/2, (sh-mh)/2
				drawGlassPanel(mx, my, mw, mh, rl.Gold, 248)
				drawUITextShadow("INCOMING KEY-SIGNED ASSET TRANSFER", mx+24, my+20, 19, rl.Gold)
				fNick := sanitizeText(offer.FromNick, 32)
				fName := sanitizeText(offer.FileName, 48)
				fKind := sanitizeText(offer.AssetKind, 16)
				drawUIText(fmt.Sprintf("From: %s  |  Item: %s (%s)", fNick, fName, fKind), mx+24, my+62, 16, rl.RayWhite)
				drawUIText("[Y] Accept & Download   -   [N / Esc] Decline", mx+24, my+mh-42, 18, rl.Lime)
			}
		}

		if pendingDrop != nil {
			drawModalBackdrop(sw, sh)
			mw, mh := int32(580), int32(200)
			mx, my := (sw-mw)/2, (sh-mh)/2
			drawGlassPanel(mx, my, mw, mh, rl.Lime, 248)
			drawUITextShadow("IMPORTED .GLB FILE", mx+24, my+20, 19, rl.Lime)
			drawUIText("File: "+pendingDrop.FileName, mx+24, my+54, 17, rl.RayWhite)
			drawUIText("[1] Equip as My Live Avatar", mx+24, my+94, 17, rl.SkyBlue)
			drawUIText("[2] Add to Prop Inventory & Arm Build", mx+24, my+124, 17, rl.Gold)
			drawUIText("[Esc] Cancel", mx+24, my+162, 15, rl.Gray)
		}

		if welcomeOpen {
			drawModalBackdrop(sw, sh)
			mw, mh := int32(660), int32(310)
			mx, my := (sw-mw)/2, (sh-mh)/2
			drawGlassPanel(mx, my, mw, mh, rl.Lime, 248)
			drawUITextShadow("WELCOME TO REKTOR87", mx+26, my+20, 21, rl.Lime)
			drawUIText("Your Ed25519 identity & starter avatars are ready.", mx+26, my+54, 16, rl.RayWhite)
			drawUIText("- [Tab]      Connect to any dedicated rektor87 server (host:port)", mx+26, my+94, 16, rl.SkyBlue)
			drawUIText("- [I]        Switch avatars, upload .glb ([U]), or arm props", mx+26, my+124, 16, rl.SkyBlue)
			drawUIText("- [G] + [P]  Enter Build Mode and place props ([Q/E/Z/X] rotate)", mx+26, my+154, 16, rl.SkyBlue)
			drawUIText("- [V] / [T]  Hold [V] for 35m proximity voice or [T] for chat", mx+26, my+184, 16, rl.SkyBlue)
			drawUIText("Press [Space], [Enter], or [Esc] to enter the world", mx+26, my+mh-38, 16, rl.Gold)
		}

		if helpOpen {
			drawModalBackdrop(sw, sh)
			mw, mh := int32(720), int32(470)
			mx, my := (sw-mw)/2, (sh-mh)/2
			drawGlassPanel(mx, my, mw, mh, rl.Gold, 248)
			drawUITextShadow("REKTOR87 CONTROLS & COMMANDS", mx+26, my+18, 19, rl.Gold)
			for i, hl := range []string{
				"[I]              : Local Inventory ([U] Upload .glb | [O] Open folder | [R] Send)",
				"Drag & Drop .glb : Import avatar or prop directly into local inventory",
				"WASD + Mouse     : Move / Look ([Shift] Sprint, [Space] Jump, [F] Walk/Fly)",
				"[C] / [R] / [H]  : 3rd-Person View (Wheel zooms) / Spawn / Waypoint toggle",
				"Look-At Target   : [E] Interact/Trade | [M] Move | [C] Clone | [Del] Remove",
				"[T] or [/]       : Chat (/help, /connect, /exportworld, /nick, /say, /me)",
				"[V] / [M] / [U]  : Hold Push-to-Talk (35m) / Mute voice / Mute world radio",
				"[G]/[Esc] [B] [N]: Toggle/Exit Build Mode / Snap-to-Grid / Next prop ([F4] Spawn)",
				"[Q/E] [Z/X] [PgU]: Yaw / Pitch & Roll tilt / Height ([+/-] scale, [P] place)",
				"[Tab] / [F2]/[F5]: Directory Browser / Client Settings / Hot-Reload GLBs",
			} {
				drawUIText(hl, mx+26, my+int32(56+i*38), 15, rl.RayWhite)
			}
		}

		rl.EndDrawing()
	}
	ns.resetSession()
}
