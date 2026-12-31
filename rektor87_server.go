package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/gorilla/websocket"
)

const (
	ProtocolVersion        = 1
	MaxWireFrameBytes      = 512 * 1024
	MaxVoiceFrameBytes     = 32 * 1024
	MaxAssetChunkChars     = 128 * 1024
	MaxCachedPropBytes     = 24 * 1024 * 1024
	MaxTotalPropCacheBytes = 512 * 1024 * 1024
	MaxPropsPerClient      = 32
	MaxTotalProps          = 512
	PingInterval           = 25 * time.Second
	PongWait               = 60 * time.Second
	WriteWait              = 5 * time.Second
	OutboundQueueSize      = 128
	MaxVoiceFramesPerSec   = 120
	maxAnnouncedPerHost    = 32 // one machine may host many worlds, but not fill the directory
)

func checkPoWTarget(nonce, pubHex string, counter uint64, bits int) bool {
	if bits <= 0 {
		return true
	}
	if bits > 28 {
		bits = 28
	}
	msg := fmt.Sprintf("rektor87-pow:%s:%s:%d", strings.TrimSpace(nonce), strings.ToLower(strings.TrimSpace(pubHex)), counter)
	sum := sha256.Sum256([]byte(msg))
	fullBytes := bits / 8
	remBits := bits % 8
	for i := 0; i < fullBytes; i++ {
		if sum[i] != 0 {
			return false
		}
	}
	if remBits > 0 {
		mask := byte(0xFF << (8 - remBits))
		if (sum[fullBytes] & mask) != 0 {
			return false
		}
	}
	return true
}

func fileSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func verifyChallengeWithCandidates(pubHex, nonce string, ts int64, domains []string, sigB64 string) bool {
	pubHex = strings.TrimSpace(pubHex)
	if len(pubHex) != 64 || strings.TrimSpace(nonce) == "" || strings.TrimSpace(sigB64) == "" {
		return false
	}
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	now := time.Now().Unix()
	if ts < now-300 || ts > now+300 {
		return false
	}
	seen := make(map[string]bool)
	for _, d := range domains {
		dom := strings.ToLower(strings.TrimSpace(d))
		if seen[dom] {
			continue
		}
		seen[dom] = true
		for _, prefix := range []string{"rektor87", "dedicated", "vektorweb"} {
			msg := fmt.Sprintf("%s:%s:%d:%s", prefix, nonce, ts, dom)
			if ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(msg), sigBytes) {
				return true
			}
		}
	}
	return false
}

func verifyChallenge(pubHex, nonce string, ts int64, domain, sigB64 string) bool {
	return verifyChallengeWithCandidates(pubHex, nonce, ts, []string{domain}, sigB64)
}

type WorldPortal struct {
	Name   string    `toml:"name" json:"name"`
	URL    string    `toml:"url" json:"url"`
	Pos    []float32 `toml:"pos" json:"pos"`
	Radius float32   `toml:"radius" json:"radius"`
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

type WorldBakedProp struct {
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

type WorldConfigTOML struct {
	World struct {
		Title string    `toml:"title"`
		MOTD  string    `toml:"motd"`
		Spawn []float32 `toml:"spawn"`
		Owner string    `toml:"owner"` // who created/claimed this world (counts toward their quota)
	} `toml:"world"`
	// Hosting is read from the main world's world.toml only.
	Hosting struct {
		PlayerWorlds      bool     `toml:"player_worlds"`        // let any player /claimworld
		WorldsPerPlayer   int      `toml:"worlds_per_player"`    // default 1
		Templates         []string `toml:"templates"`            // worlds players may copy when claiming
		ClaimedMaxProps   int      `toml:"claimed_max_props"`    // limits written into claimed worlds
		ClaimedMaxCacheMB int      `toml:"claimed_max_cache_mb"` //   (0 = server defaults)
	} `toml:"hosting"`
	Rules struct {
		PlacementMode     string   `toml:"placement_mode"`
		MaxPlayers        int      `toml:"max_players"`
		Admins            []string `toml:"admins"`
		FederatedBans     *bool    `toml:"federated_bans"`
		BanFeeds          []string `toml:"ban_feeds"`
		HorrorMode        *bool    `toml:"horror_mode"`
		BackupIntervalMin int      `toml:"backup_interval_min"`
		IdleTimeoutMin    int      `toml:"idle_timeout_min"`
		AnnounceJoins     *bool    `toml:"announce_joins"`
		MaxProps          int      `toml:"max_props"`            // total props in this world (default 512)
		MaxPropsPerPlayer int      `toml:"max_props_per_player"` // per player (default 32)
		MaxCacheMB        int      `toml:"max_cache_mb"`         // disk used by uploaded prop files (default 512)
	} `toml:"rules"`
	Audio struct {
		StreamURL string `toml:"stream_url"`
		Title     string `toml:"title"`
	} `toml:"audio"`
	Portals       []WorldPortal    `toml:"portals"`
	Props         []WorldBakedProp `toml:"props"`
	Announcements []struct {
		Text        string `toml:"text"`
		IntervalMin int    `toml:"interval_min"`
	} `toml:"announcements"`
}

type StatusResponse struct {
	ProtoVersion  int    `json:"proto_version"`
	ServerName    string `json:"server_name"`
	Title         string `json:"title"`
	Domain        string `json:"domain"`
	WorldURL      string `json:"world_url,omitempty"`
	PlacementMode string `json:"placement_mode"`
	PoWBits       int    `json:"pow_bits,omitempty"`
	Online        int    `json:"online"`
	MaxPlayers    int    `json:"max_players,omitempty"`
	Props         int    `json:"props"`
	HorrorActive  bool   `json:"horror_active,omitempty"`
	MOTD          string `json:"motd,omitempty"`
	RadioTitle    string `json:"radio_title,omitempty"`
	UptimeSec     int64  `json:"uptime_sec"`
	LastSeenUnix  int64  `json:"last_seen_unix,omitempty"`
}

type DirectoryResponse struct {
	Worlds []StatusResponse `json:"worlds"`
}

type outboundFrame struct {
	msgType int
	data    []byte
	dropOK  bool
}

type ClientConn struct {
	conn           *websocket.Conn
	send           chan outboundFrame
	closeOnce      sync.Once
	done           chan struct{} // closed by close(); tells senders and the writer to stop
	pubKey         string
	hwID           string
	ip             string
	nick           string
	avatarHash     string
	animClip       int
	avatarScale    float32
	capabilities   []string
	pos            [3]float32
	yaw            float32
	hasState       bool
	lastStateAt    time.Time
	lastChatAt     time.Time
	lastSpawnAt    time.Time
	lastReqAssetAt time.Time
	msgWindowStart time.Time
	msgWindowCount int
	voiceWinStart  time.Time
	voiceWinCount  int
	lastReportAt   time.Time
	lastClaimAt    time.Time
	lastMuteNote   time.Time
	mutedUntilNano atomic.Int64 // unix nanos; 0 = not muted (mirrors Rektor87Server.mutedUntil)
	lastActiveNano atomic.Int64 // unix nanos; read by the idle-timeout ticker
}

func newClientConn(conn *websocket.Conn) *ClientConn {
	return &ClientConn{
		conn: conn,
		send: make(chan outboundFrame, OutboundQueueSize),
		done: make(chan struct{}),
	}
}

// close ends the connection. The send queue is never closed (senders race with it);
// instead done is closed, the writer flushes what is queued — so a kick or error
// message still reaches the player — and then closes the socket. A timer closes it
// regardless if the peer is too slow to flush to.
func (c *ClientConn) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		time.AfterFunc(2*time.Second, func() { _ = c.conn.Close() })
	})
}

func (c *ClientConn) enqueueJSON(v any, dropOK bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	c.enqueueRaw(websocket.TextMessage, b, dropOK)
}

func (c *ClientConn) enqueueRaw(msgType int, payload []byte, dropOK bool) {
	frame := outboundFrame{msgType: msgType, data: payload, dropOK: dropOK}
	select {
	case <-c.done:
		return
	default:
	}
	if dropOK {
		select {
		case c.send <- frame:
		default:
		}
		return
	}
	select {
	case c.send <- frame:
	case <-c.done:
	case <-time.After(250 * time.Millisecond):
		c.close()
	}
}

func (c *ClientConn) writePump() {
	ticker := time.NewTicker(PingInterval)
	defer func() {
		ticker.Stop()
		c.close()
		_ = c.conn.Close()
	}()
	for {
		select {
		case frame := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(WriteWait))
			if err := c.conn.WriteMessage(frame.msgType, frame.data); err != nil {
				return
			}
		case <-c.done:
			// Flush what was queued before the close, then say goodbye.
			_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
			for {
				select {
				case frame := <-c.send:
					if err := c.conn.WriteMessage(frame.msgType, frame.data); err != nil {
						return
					}
					continue
				default:
				}
				break
			}
			_ = c.conn.WriteMessage(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"))
			return
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(WriteWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

var upgrader = websocket.Upgrader{
	Subprotocols: []string{"rektor87.v1", "dedicated.v1", "vektorweb.v1"},
	CheckOrigin:  func(r *http.Request) bool { return true },
}

type AssetAssembler struct {
	FromPub   string
	Total     int
	Bytes     int
	Chunks    map[int][]byte
	CreatedAt time.Time
}

type Rektor87Server struct {
	domain            string
	domainExplicit    bool            // -domain was given: logins must be signed for exactly that name
	worldName         string          // "" for the main world, else the path segment it is served under
	parent            *Rektor87Server // main world, for sub-worlds: its admins are admins here too
	host              *worldHost      // the set of worlds this process hosts (nil in unit tests)
	stopLoops         context.CancelFunc
	tomlAdmins        map[string]bool // admins listed in this world's own world.toml
	inheritedAdmins   map[string]bool // admin keys copied from parent
	worldDir          string
	auditMu           sync.Mutex
	serveHTTP         bool
	powBits           atomic.Int32
	ipHandshakeAt     map[string][]time.Time
	placementMode     string
	placementExplicit bool
	trustProxy        bool
	verbose           atomic.Bool
	announceURLs      []string
	announceOK        map[string]bool // last result per directory, to log only changes
	worldURL          string
	startedAt         time.Time

	mu              sync.RWMutex
	worldTitle      string
	worldMOTD       string
	worldSpawn      []float32
	worldPortals    []WorldPortal
	radioURL        string
	radioTitle      string
	adminKeys       map[string]bool
	builderKeys     map[string]bool
	buildersModTime time.Time

	// Per-world limits (world.toml [rules]); see effectiveLimitsLocked.
	maxProps          int
	maxPropsPerPlayer int
	maxCacheBytes     int64

	ownerKey string       // [world] owner
	hosting  hostingRules // [hosting], main world only

	// Moderation: moderators.txt, temporary mutes, and recent player reports.
	modKeys       map[string]bool
	modsModTime   time.Time
	mutedUntil    map[string]time.Time
	reports       []playerReport
	announcements []struct {
		Text        string
		IntervalMin int
	}
	announceIdx         int
	lastAnnounceAt      time.Time
	cliAdmins           map[string]bool
	firstAdminClaimed   bool
	maxPlayers          int
	horrorMode          bool
	lastHorrorBroadcast bool
	idleTimeoutMin      int
	announceJoins       bool
	backupIntervalMin   int
	lastAutoBackupAt    time.Time
	lastAutoBackupHash  string
	bannedKeys          map[string]bool
	federatedBans       bool
	banFeeds            []string
	fedBannedKeys       map[string]bool
	lastFedSyncAt       time.Time
	bannedIPs           map[string]bool
	bannedHWIDs         map[string]bool
	blockedItems        map[string]bool
	bansModTime         time.Time
	ipBansModTime       time.Time
	hwBansModTime       time.Time
	blockedModTime      time.Time
	tomlModTime         time.Time
	clients             map[string]*ClientConn
	props               map[string]WireMsg
	propAssemblies      map[string]*AssetAssembler
	ipConns             map[string]int
	announcedWorlds     map[string]StatusResponse
}

func main() {
	addr := flag.String("addr", "0.0.0.0:7777", "Dedicated server listen address (host:port)")
	domain := flag.String("domain", "", "Public domain or IP bound to Ed25519 challenges (auto-detected from -addr if empty)")
	worldDir := flag.String("dir", "./rektor87_world", "World folder to initialize, serve, and persist")
	worldsDir := flag.String("worlds", "", "Folder of extra worlds: each subfolder <name> is hosted at host:port/<name> alongside the main world")
	serveHTTP := flag.Bool("http", true, "Serve world files, /status.json, and /directory.json on the dedicated server")
	placement := flag.String("placement", "ephemeral", "Prop placement mode: forbid | ephemeral | admin_only | verified_only | persistent")
	trustProxy := flag.Bool("trust-proxy", false, "Trust X-Real-IP / X-Forwarded-For headers from a local proxy")
	announceFlag := flag.String("announce", "", "List this world in one or more directories: comma-separated http(s) URLs of rektor87 servers, pinged every 60s")
	adminFlag := flag.String("admin", "", "Comma-separated 64-char hex Ed25519 admin public keys")
	logFileFlag := flag.String("log", "", "Path to log file (defaults to <dir>/rektor87.log, set 'none' to disable)")
	verboseFlag := flag.Bool("verbose", false, "Enable verbose debug logging")
	powBitsFlag := flag.Int("pow-bits", 12, "Proof-of-work difficulty bits required on AUTH (0 to disable, max 24)")
	flag.Parse()

	placementExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "placement" {
			placementExplicit = true
		}
	})

	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	if !isValidPlacementMode(*placement) {
		log.Fatalf("invalid -placement %q (expected forbid, ephemeral, admin_only, verified_only, or persistent)", *placement)
	}

	resolvedDomain := strings.TrimSpace(*domain)
	domainExplicit := resolvedDomain != ""
	if resolvedDomain == "" {
		host := *addr
		if idx := strings.LastIndex(host, ":"); idx != -1 {
			host = host[:idx]
		}
		if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
			resolvedDomain = "127.0.0.1"
		} else {
			resolvedDomain = host
		}
	}

	_ = mime.AddExtensionType(".glb", "model/gltf-binary")
	_ = mime.AddExtensionType(".toml", "application/toml")
	_ = mime.AddExtensionType(".lua", "text/x-lua")

	if err := ensureWorldDir(*worldDir, *addr, resolvedDomain, *placement); err != nil {
		log.Fatalf("failed initializing world folder %s: %v", *worldDir, err)
	}

	logPath := strings.TrimSpace(*logFileFlag)
	if logPath == "" {
		logPath = filepath.Join(*worldDir, "rektor87.log")
	}
	if !strings.EqualFold(logPath, "none") {
		if st, err := os.Stat(logPath); err == nil && st.Size() > 10*1024*1024 {
			_ = os.Rename(logPath, logPath+".1")
		}
		if lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
			log.SetOutput(io.MultiWriter(os.Stderr, lf))
			defer lf.Close()
		}
	}

	cliAdmins := make(map[string]bool)
	for _, k := range strings.Split(*adminFlag, ",") {
		k = strings.ToLower(strings.TrimSpace(k))
		if isValidHex64(k) {
			cliAdmins[k] = true
		}
	}

	port := "7777"
	if idx := strings.LastIndex(*addr, ":"); idx != -1 {
		port = (*addr)[idx+1:]
	}
	joinURL := fmt.Sprintf("http://%s:%s/world.toml", resolvedDomain, port)
	if port == "443" {
		joinURL = fmt.Sprintf("https://%s/world.toml", resolvedDomain)
	} else if port == "80" {
		joinURL = fmt.Sprintf("http://%s/world.toml", resolvedDomain)
	}

	announceTargets, err := parseAnnounceTargets(*announceFlag)
	if err != nil {
		log.Fatal(err)
	}

	clampedPoW := *powBitsFlag
	if clampedPoW < 0 {
		clampedPoW = 0
	} else if clampedPoW > 24 {
		clampedPoW = 24
	}
	opts := worldOptions{
		domain: resolvedDomain, domainExplicit: domainExplicit, serveHTTP: *serveHTTP,
		placement: *placement, placementExplicit: placementExplicit, trustProxy: *trustProxy,
		announceURLs: announceTargets, cliAdmins: cliAdmins, verbose: *verboseFlag, powBits: clampedPoW,
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	host := &worldHost{
		subs: make(map[string]*Rektor87Server), opts: opts, worldsDir: strings.TrimSpace(*worldsDir),
		listenAddr: *addr, baseURL: strings.TrimSuffix(joinURL, "/world.toml"), ctx: bgCtx,
	}
	srv := newWorld(opts, "", *worldDir, joinURL, nil)
	srv.host, host.main = host, srv
	host.startLoops(srv)
	if host.worldsDir != "" {
		names, err := discoverWorldFolders(host.worldsDir)
		if err != nil {
			log.Fatalf("failed reading -worlds folder %s: %v", host.worldsDir, err)
		}
		for _, name := range names {
			if _, err := host.openWorld(name); err != nil {
				log.Fatalf("failed starting world %q: %v", name, err)
			}
		}
	}
	if !domainExplicit {
		log.Printf("NOTE: -domain not set — logins are accepted for any host name. On a public server pass -domain <your hostname or IP>.")
	}
	if len(srv.adminKeys) == 0 && !srv.firstAdminClaimed {
		log.Printf("WARNING: no admins configured — the FIRST player to connect becomes admin. Pass -admin <pubkey> to pin one instead.")
	}

	go srv.stdinAdminLoop()

	mux := http.NewServeMux()
	mux.Handle("/", &worldRouter{host: host})

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	log.Printf("  ____  _____ _  _______ ___  ____   ___ _____ ")
	log.Printf(" |  _ \\| ____| |/ /_   _/ _ \\|  _ \\ / _ \\___  |")
	log.Printf(" | |_) |  _| | ' /  | || | | | |_) | (_) | / / ")
	log.Printf(" |  _ <| |___| . \\  | || |_| |  _ < > _ < / /  ")
	log.Printf(" |_| \\_\\_____|_|\\_\\ |_| \\___/|_| \\_\\___//_/   ")
	log.Printf("rektor87 dedicated server v%d listening on %s (domain=%s, placement=%s, pow_bits=%d)",
		ProtocolVersion, *addr, resolvedDomain, srv.currentPlacement(), srv.powBits.Load())
	log.Printf("World folder : %s (log=%s, verbose=%v)", *worldDir, logPath, *verboseFlag)
	if *serveHTTP {
		log.Printf("World URL    : %s", joinURL)
		log.Printf("Status URL   : http://%s:%s/status.json", resolvedDomain, port)
	}
	for _, w := range host.worlds()[1:] {
		log.Printf("Extra world  : %s  (join with %s:%s/%s, folder %s)", w.worldTitle, resolvedDomain, port, w.worldName, w.worldDir)
	}
	if len(announceTargets) > 0 {
		log.Printf("Announcing   : %s (every 60s) as %s", strings.Join(announceTargets, ", "), joinURL)
		if ip := net.ParseIP(resolvedDomain); resolvedDomain == "localhost" || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate())) {
			log.Printf("WARNING: this world announces itself as %q, which other players can't reach. Pass -domain <public hostname or IP>.", resolvedDomain)
		}
	}

	stop := make(chan os.Signal, 1)
	reloadSig := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	signal.Notify(reloadSig, syscall.SIGUSR1)

	go func() {
		for range reloadSig {
			log.Printf("Received SIGUSR1 — reloading bans.txt, blocked_items.txt, and world.toml")
			for _, w := range host.worlds() {
				w.reloadConfigFiles(true)
			}
		}
	}()

	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-stop
	bgCancel()
	log.Printf("Shutting down rektor87 dedicated server...")
	allWorlds := host.worlds()
	for _, w := range allWorlds {
		w.broadcast("", WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: "Server shutting down — saving world state...", Timestamp: time.Now().Unix()}, false)
		w.mu.Lock()
		if isPersistentPlacement(w.placementMode) && len(w.props) > 0 {
			if fname, err := w.backupPersistentPropsLocked(); err == nil {
				log.Printf("Saved shutdown prop backup: %s", filepath.Join(w.worldDir, "backups", fname))
			}
		}
		w.mu.Unlock()
	}
	time.Sleep(250 * time.Millisecond)
	for _, w := range allWorlds {
		w.shutdown()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	_ = httpSrv.Close()
	log.Printf("Shutdown complete.")
}

// worldOptions are the process-wide settings every hosted world shares.
type worldOptions struct {
	domain            string
	domainExplicit    bool
	serveHTTP         bool
	placement         string
	placementExplicit bool
	trustProxy        bool
	announceURLs      []string
	cliAdmins         map[string]bool
	verbose           bool
	powBits           int
}

// newWorld builds one hosted world from its folder. name is "" for the main world;
// sub-worlds get a parent, whose admins also administer them.
func newWorld(o worldOptions, name, dir, joinURL string, parent *Rektor87Server) *Rektor87Server {
	w := &Rektor87Server{
		domain:            o.domain,
		domainExplicit:    o.domainExplicit,
		worldName:         name,
		parent:            parent,
		inheritedAdmins:   make(map[string]bool),
		tomlAdmins:        make(map[string]bool),
		worldDir:          dir,
		serveHTTP:         o.serveHTTP,
		ipHandshakeAt:     make(map[string][]time.Time),
		placementMode:     o.placement,
		placementExplicit: o.placementExplicit,
		trustProxy:        o.trustProxy,
		announceURLs:      o.announceURLs,
		announceOK:        make(map[string]bool),
		worldURL:          joinURL,
		startedAt:         time.Now(),
		worldTitle:        "Rektor87 Dedicated World",
		worldSpawn:        []float32{0.0, 2.0, 10.0},
		adminKeys:         make(map[string]bool),
		cliAdmins:         o.cliAdmins,
		bannedKeys:        make(map[string]bool),
		federatedBans:     true,
		fedBannedKeys:     make(map[string]bool),
		bannedIPs:         make(map[string]bool),
		bannedHWIDs:       make(map[string]bool),
		blockedItems:      make(map[string]bool),
		clients:           make(map[string]*ClientConn),
		props:             make(map[string]WireMsg),
		propAssemblies:    make(map[string]*AssetAssembler),
		ipConns:           make(map[string]int),
		announcedWorlds:   make(map[string]StatusResponse),
		modKeys:           make(map[string]bool),
		mutedUntil:        make(map[string]time.Time),
	}
	w.verbose.Store(o.verbose)
	w.powBits.Store(int32(o.powBits))
	// Only the main world hands admin to its first visitor; sub-worlds inherit.
	w.firstAdminClaimed = parent != nil
	w.syncInheritedAdmins()
	w.reloadConfigFiles(true)
	// Use the effective mode (world.toml may override the flag default), otherwise a
	// world switched to persistent via /setplacement would start empty and then
	// overwrite world_props.json on the first change.
	if isPersistentPlacement(w.placementMode) {
		w.loadPersistentProps()
	}
	return w
}

var worldNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// discoverWorldFolders lists the sub-world names under the -worlds folder. A name is
// the URL path segment, so only lowercase letters, digits, '-' and '_' are allowed.
func discoverWorldFolders(root string) ([]string, error) {
	if err := os.MkdirAll(root, 0755); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if !worldNameRe.MatchString(e.Name()) {
			log.Printf("Skipping world folder %q: names may only use a-z, 0-9, '-' and '_' (max 32)", e.Name())
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if len(names) > 64 {
		log.Printf("Hosting the first 64 of %d world folders", len(names))
		names = names[:64]
	}
	return names, nil
}

// worldHost is the set of worlds one server process hosts: the main world at "/"
// and any number of sub-worlds at "/<name>/". Worlds can be added and removed while
// the server runs. Lock order: never take host.mu while holding a world's mu.
type worldHost struct {
	claimMu    sync.Mutex
	lastClaim  map[string]time.Time // per IP: when a player last claimed a world
	mu         sync.RWMutex
	main       *Rektor87Server
	subs       map[string]*Rektor87Server
	opts       worldOptions
	worldsDir  string // "" when the server was started without -worlds
	listenAddr string
	baseURL    string // http://host:port
	ctx        context.Context
}

const maxHostedWorlds = 64

// worlds returns the main world followed by the sub-worlds in name order.
func (h *worldHost) worlds() []*Rektor87Server {
	h.mu.RLock()
	defer h.mu.RUnlock()
	names := make([]string, 0, len(h.subs))
	for n := range h.subs {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]*Rektor87Server, 0, len(names)+1)
	out = append(out, h.main)
	for _, n := range names {
		out = append(out, h.subs[n])
	}
	return out
}

// lookup finds a world by name; "main" (or "") is the main world.
func (h *worldHost) lookup(name string) *Rektor87Server {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "main" {
		return h.main
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.subs[name]
}

// startLoops runs a world's background work until the world or the server stops.
func (h *worldHost) startLoops(w *Rektor87Server) {
	if h.ctx == nil {
		return
	}
	ctx, cancel := context.WithCancel(h.ctx)
	w.stopLoops = cancel
	go w.watchLoop(ctx)
	if len(w.announceURLs) > 0 {
		go w.announceLoop(ctx)
	}
}

// hostingRules are the main world's [hosting] settings.
type hostingRules struct {
	PlayerWorlds      bool
	PerPlayer         int
	Templates         []string
	ClaimedMaxProps   int
	ClaimedMaxCacheMB int
}

// worldSpec says how a new world should start out.
type worldSpec struct {
	Owner      string          // becomes the world's owner and admin ("" = none)
	Template   *Rektor87Server // copy this world's look, props and script (nil = starter world)
	MaxProps   int             // written to [rules] when > 0
	MaxCacheMB int
}

// openWorld brings the folder <worldsDir>/<name> online as a sub-world, creating it
// (with starter files and the name as its title) when it does not exist yet.
func (h *worldHost) openWorld(name string) (*Rektor87Server, error) {
	return h.createWorld(name, worldSpec{})
}

// createWorld is openWorld with a starting owner, template and limits. Those only
// apply to a world that doesn't exist yet; an existing folder is opened as it is.
func (h *worldHost) createWorld(name string, spec worldSpec) (*Rektor87Server, error) {
	if h.worldsDir == "" {
		return nil, errors.New("this server was started without -worlds <folder>, so it can only host the main world")
	}
	if !worldNameRe.MatchString(name) || name == "main" {
		return nil, errors.New("world names use a-z, 0-9, '-' and '_' (max 32 characters) and can't be \"main\"")
	}
	h.mu.RLock()
	_, exists := h.subs[name]
	count := len(h.subs)
	h.mu.RUnlock()
	if exists {
		return nil, fmt.Errorf("a world named %q is already running", name)
	}
	if count >= maxHostedWorlds {
		return nil, fmt.Errorf("this server already hosts %d worlds", maxHostedWorlds)
	}
	// The name becomes a path on the main world's address; don't shadow its files.
	if _, err := os.Stat(filepath.Join(h.main.worldDir, name)); err == nil {
		return nil, fmt.Errorf("the main world folder already contains %q", name)
	}
	dir := filepath.Join(h.worldsDir, name)
	tomlPath := filepath.Join(dir, "world.toml")
	fresh := false
	if _, err := os.Stat(tomlPath); os.IsNotExist(err) {
		fresh = true
	}
	if !fresh && (spec.Template != nil || spec.Owner != "") {
		return nil, fmt.Errorf("a folder for %q already exists on the server; open it with /newworld %s", name, name)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	if fresh && spec.Template != nil {
		if err := copyWorldTemplate(spec.Template, dir); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("copying the template failed: %v", err)
		}
	}
	if err := ensureWorldDir(dir, h.listenAddr, h.opts.domain, h.opts.placement); err != nil {
		return nil, err
	}
	if fresh {
		if raw, err := os.ReadFile(tomlPath); err == nil {
			lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			lines = setTOMLKey(lines, "world", "title", fmt.Sprintf("title = %q", name))
			// A copied world starts with its own staff, not the template's.
			admins := "admins = []"
			if spec.Owner != "" {
				lines = setTOMLKey(lines, "world", "owner", fmt.Sprintf("owner = %q", spec.Owner))
				admins = fmt.Sprintf("admins = [%q]", spec.Owner)
			} else {
				lines = setTOMLKey(lines, "world", "owner", `owner = ""`)
			}
			lines = setTOMLKey(lines, "rules", "admins", admins)
			if spec.MaxProps > 0 {
				lines = setTOMLKey(lines, "rules", "max_props", fmt.Sprintf("max_props = %d", spec.MaxProps))
			}
			if spec.MaxCacheMB > 0 {
				lines = setTOMLKey(lines, "rules", "max_cache_mb", fmt.Sprintf("max_cache_mb = %d", spec.MaxCacheMB))
			}
			_ = writeFileAtomic(tomlPath, []byte(strings.Join(lines, "\n")))
		}
	}
	// -placement is the default for new worlds; after that each sub-world's own
	// world.toml decides, so worlds on one server can have different rules.
	subOpts := h.opts
	subOpts.placementExplicit = false
	w := newWorld(subOpts, name, dir, h.baseURL+"/"+name+"/world.toml", h.main)
	w.host = h
	h.mu.Lock()
	if _, raced := h.subs[name]; raced {
		h.mu.Unlock()
		return nil, fmt.Errorf("a world named %q is already running", name)
	}
	h.subs[name] = w
	h.mu.Unlock()
	h.startLoops(w)
	return w, nil
}

const (
	templateMaxBytes = 1 << 30
	templateMaxFiles = 5000
)

// copyWorldTemplate copies what makes a world look and behave the way it does —
// world.toml, the public assets (environment, script, images, sounds), the saved
// props and the uploaded prop files — into a new folder. Logs, bans, staff lists
// and backups are deliberately left behind.
func copyWorldTemplate(src *Rektor87Server, dstDir string) error {
	src.mu.Lock()
	if isPersistentPlacement(src.placementMode) {
		src.savePersistentPropsLocked() // make sure the copy sees the latest props
	}
	src.mu.Unlock()
	srcDir := src.worldDir
	var total int64
	files := 0
	return filepath.WalkDir(srcDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil || rel == "." {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		base := d.Name()
		if strings.HasPrefix(base, ".") || relSlash == "backups" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dstDir, rel), 0755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		inCache := strings.HasPrefix(relSlash, "prop_cache/")
		keep := relSlash == "world.toml" || relSlash == "world_props.json" ||
			(inCache && (strings.HasSuffix(base, ".glb") || strings.HasSuffix(base, ".owner"))) ||
			(!inCache && isPublicWorldPath("/"+relSlash))
		if !keep {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		total += info.Size()
		files++
		if total > templateMaxBytes || files > templateMaxFiles {
			return errors.New("the template world is too large to copy")
		}
		return copyFile(p, filepath.Join(dstDir, rel))
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

const claimCooldown = 5 * time.Minute

// claimRetryDelay spaces out /claimworld attempts on one connection (shortened in tests).
var claimRetryDelay = 10 * time.Second

// allowClaimFrom rate-limits world claims per connection address: identities are
// free to create, so the per-player quota alone would not stop one person.
func (h *worldHost) allowClaimFrom(ip string) bool {
	h.claimMu.Lock()
	defer h.claimMu.Unlock()
	if h.lastClaim == nil {
		h.lastClaim = make(map[string]time.Time)
	}
	now := time.Now()
	for k, t := range h.lastClaim {
		if now.Sub(t) > claimCooldown {
			delete(h.lastClaim, k)
		}
	}
	if _, recent := h.lastClaim[ip]; recent {
		return false
	}
	h.lastClaim[ip] = now
	return true
}

func (h *worldHost) forgetClaimFrom(ip string) {
	h.claimMu.Lock()
	delete(h.lastClaim, ip)
	h.claimMu.Unlock()
}

// pruneRemovedWorlds deletes the oldest ".removed-*" folders beyond keep, so players
// who claim and remove worlds repeatedly can't fill the disk.
func (h *worldHost) pruneRemovedWorlds(keep int) {
	entries, err := os.ReadDir(h.worldsDir)
	if err != nil {
		return
	}
	type removed struct {
		name string
		at   int64
	}
	var list []removed
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), ".removed-") {
			continue
		}
		at, _ := strconv.ParseInt(e.Name()[strings.LastIndex(e.Name(), "-")+1:], 10, 64)
		list = append(list, removed{e.Name(), at})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].at > list[j].at })
	for i := keep; i < len(list); i++ {
		_ = os.RemoveAll(filepath.Join(h.worldsDir, list[i].name))
	}
}

// worldsOwnedBy counts the hosted worlds whose owner of record is this key.
func (h *worldHost) worldsOwnedBy(pubLower string) int {
	n := 0
	for _, w := range h.worlds() {
		w.mu.RLock()
		if w.ownerKey == pubLower {
			n++
		}
		w.mu.RUnlock()
	}
	return n
}

// closeWorld takes a sub-world offline: players are disconnected, props are saved,
// and the folder is kept but renamed (".removed-<name>-<time>") so the world does
// not come back on the next start. Rename it back to restore the world.
func (h *worldHost) closeWorld(name string) (string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "main" {
		return "", errors.New("the main world can't be removed")
	}
	h.mu.Lock()
	w := h.subs[name]
	delete(h.subs, name)
	h.mu.Unlock()
	if w == nil {
		return "", fmt.Errorf("no world named %q is running", name)
	}
	if w.stopLoops != nil {
		w.stopLoops()
	}
	w.broadcast("", WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: "This world is being taken offline.", Timestamp: time.Now().Unix()}, false)
	time.Sleep(150 * time.Millisecond)
	w.shutdown()
	kept := filepath.Join(h.worldsDir, fmt.Sprintf(".removed-%s-%d", name, time.Now().Unix()))
	if err := os.Rename(w.worldDir, kept); err != nil {
		return w.worldDir, fmt.Errorf("world is offline, but its folder could not be renamed: %v", err)
	}
	return kept, nil
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// effectiveLimitsLocked returns this world's prop and upload limits, falling back to
// the built-in defaults for anything world.toml leaves unset.
func (s *Rektor87Server) effectiveLimitsLocked() (props, perPlayer int, cacheBytes int64) {
	props, perPlayer, cacheBytes = s.maxProps, s.maxPropsPerPlayer, s.maxCacheBytes
	if props <= 0 {
		props = MaxTotalProps
	}
	if perPlayer <= 0 {
		perPlayer = MaxPropsPerClient
	}
	if cacheBytes <= 0 {
		cacheBytes = MaxTotalPropCacheBytes
	}
	return
}

func (s *Rektor87Server) maxPropsOrDefault() int {
	if s.maxProps > 0 {
		return s.maxProps
	}
	return MaxTotalProps
}

func (s *Rektor87Server) cacheLimitBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, _, c := s.effectiveLimitsLocked()
	return c
}

// playerReport is one /report, kept in memory for /reports and written to audit.log.
type playerReport struct {
	At                    time.Time
	ByNick, ByPub         string
	TargetNick, TargetPub string
	Reason                string
}

const (
	maxKeptReports     = 50
	defaultMuteMinutes = 10
	maxMuteMinutes     = 24 * 60
)

// isStaffLocked: admins and moderators may kick, mute and read reports.
func (s *Rektor87Server) isStaffLocked(pubLower string) bool {
	return s.adminKeys[pubLower] || s.modKeys[pubLower]
}

// muteLeft reports how long this connection is still muted (0 = not muted).
func (c *ClientConn) muteLeft() time.Duration {
	until := c.mutedUntilNano.Load()
	if until == 0 {
		return 0
	}
	if left := time.Until(time.Unix(0, until)); left > 0 {
		return left
	}
	c.mutedUntilNano.Store(0)
	return 0
}

// findOnlineLocked finds a connected player by exact nick, then by key prefix.
func (s *Rektor87Server) findOnlineLocked(q string) *ClientConn {
	q = strings.ToLower(strings.TrimSpace(q))
	if len(q) < 2 {
		return nil
	}
	for _, peer := range s.clients {
		if strings.EqualFold(peer.nick, q) {
			return peer
		}
	}
	for pub, peer := range s.clients {
		if strings.HasPrefix(strings.ToLower(pub), q) {
			return peer
		}
	}
	return nil
}

func isModerationCommand(txt string) bool {
	for _, c := range []string{"/report", "/reports", "/mute", "/unmute", "/mods", "/addmod", "/delmod"} {
		if txt == c || strings.HasPrefix(txt, c+" ") {
			return true
		}
	}
	return false
}

// handleModerationCommand runs /report (anyone), /kick /mute /unmute /reports
// (admins and moderators) and /addmod /delmod /mods (admins).
func (s *Rektor87Server) handleModerationCommand(cc *ClientConn, cmd string) {
	pubLower := strings.ToLower(cc.pubKey)
	fields := strings.Fields(cmd)
	verb, args := fields[0], fields[1:]
	s.mu.RLock()
	isAdmin, isStaff := s.adminKeys[pubLower], s.isStaffLocked(pubLower)
	s.mu.RUnlock()

	if verb == "/report" {
		if len(args) < 2 {
			s.whisper(cc, "Usage: /report <player> <what happened>")
			return
		}
		if !cc.lastReportAt.IsZero() && time.Since(cc.lastReportAt) < 30*time.Second {
			s.whisper(cc, "Please wait a little before sending another report.")
			return
		}
		reason := sanitizeControlChars(strings.Join(args[1:], " "), 200)
		s.mu.Lock()
		target := s.findOnlineLocked(args[0])
		if target == nil || target == cc {
			s.mu.Unlock()
			s.whisper(cc, "No other player here matches "+sanitizeControlChars(args[0], 40)+".")
			return
		}
		rep := playerReport{At: time.Now(), ByNick: cc.nick, ByPub: pubLower, TargetNick: target.nick, TargetPub: strings.ToLower(target.pubKey), Reason: reason}
		s.reports = append(s.reports, rep)
		if len(s.reports) > maxKeptReports {
			s.reports = s.reports[len(s.reports)-maxKeptReports:]
		}
		var staff []*ClientConn
		for pub, peer := range s.clients {
			if s.isStaffLocked(strings.ToLower(pub)) && peer != cc {
				staff = append(staff, peer)
			}
		}
		s.mu.Unlock()
		cc.lastReportAt = time.Now()
		s.appendAuditLog("REPORT", rep.ByNick, rep.ByPub, fmt.Sprintf("target=%s (%s) reason=%s", rep.TargetNick, rep.TargetPub, rep.Reason))
		log.Printf("Report%s: %s reported %s (%s): %s", s.logTag(), rep.ByNick, rep.TargetNick, rep.TargetPub[:12], rep.Reason)
		for _, st := range staff {
			s.whisper(st, fmt.Sprintf("Report from %s about %s: %s  (/reports to review, /mute or /kick to act)", rep.ByNick, rep.TargetNick, rep.Reason))
		}
		if len(staff) > 0 {
			s.whisper(cc, "Thanks — your report was sent to the moderators who are online.")
		} else {
			s.whisper(cc, "Thanks — your report was saved for the moderators.")
		}
		return
	}

	if !isStaff {
		s.sendError(cc, "ERR_FORBIDDEN", "moderator or admin privileges required")
		return
	}
	log.Printf("[ADMIN AUDIT] by=%s (%s): %s", cc.nick, pubLower[:12], sanitizeControlChars(cmd, 180))
	s.appendAuditLog("MOD_CMD", cc.nick, cc.pubKey, cmd)

	switch verb {
	case "/reports":
		s.mu.RLock()
		recent := append([]playerReport(nil), s.reports...)
		s.mu.RUnlock()
		if len(recent) == 0 {
			s.whisper(cc, "No reports since the server started. Older ones are in audit.log.")
			return
		}
		if len(recent) > 5 {
			recent = recent[len(recent)-5:]
		}
		for _, r := range recent {
			s.whisper(cc, fmt.Sprintf("[%s] %s reported %s (%s): %s", r.At.Format("15:04"), r.ByNick, r.TargetNick, r.TargetPub[:12], r.Reason))
		}
	case "/kick", "/mute":
		if len(args) < 1 {
			s.whisper(cc, "Usage: "+verb+" <player>"+map[string]string{"/kick": "", "/mute": " [minutes]"}[verb])
			return
		}
		minutes := defaultMuteMinutes
		if verb == "/mute" && len(args) > 1 {
			if n, err := strconv.Atoi(args[1]); err == nil {
				minutes = clampInt(n, 1, maxMuteMinutes)
			}
		}
		s.mu.Lock()
		target := s.findOnlineLocked(args[0])
		if target == nil || target == cc {
			s.mu.Unlock()
			s.whisper(cc, "No other player here matches "+sanitizeControlChars(args[0], 40)+".")
			return
		}
		tPub := strings.ToLower(target.pubKey)
		if s.adminKeys[tPub] || (s.modKeys[tPub] && !isAdmin) {
			s.mu.Unlock()
			s.whisper(cc, "You can't do that to an admin or another moderator.")
			return
		}
		tNick := target.nick
		if verb == "/mute" {
			until := time.Now().Add(time.Duration(minutes) * time.Minute)
			s.mutedUntil[tPub] = until // survives a reconnect
			target.mutedUntilNano.Store(until.UnixNano())
		}
		s.mu.Unlock()
		if verb == "/mute" {
			s.whisper(target, fmt.Sprintf("You have been muted for %d minutes by a moderator.", minutes))
			s.whisper(cc, fmt.Sprintf("Muted %s for %d minutes.", tNick, minutes))
			return
		}
		s.sendError(target, "ERR_KICKED", "you were kicked by a moderator")
		target.close()
		s.broadcast("", WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: tNick + " was kicked by a moderator.", Timestamp: time.Now().Unix()}, false)
	case "/unmute":
		if len(args) != 1 {
			s.whisper(cc, "Usage: /unmute <player>")
			return
		}
		s.mu.Lock()
		target := s.findOnlineLocked(args[0])
		found := false
		if target != nil {
			_, found = s.mutedUntil[strings.ToLower(target.pubKey)]
			delete(s.mutedUntil, strings.ToLower(target.pubKey))
			target.mutedUntilNano.Store(0)
		}
		s.mu.Unlock()
		if !found {
			s.whisper(cc, "That player isn't muted.")
			return
		}
		s.whisper(target, "You are no longer muted.")
		s.whisper(cc, "Unmuted "+target.nick+".")
	case "/mods", "/addmod", "/delmod":
		if !isAdmin {
			s.sendError(cc, "ERR_FORBIDDEN", "admin privileges required")
			return
		}
		modsPath := filepath.Join(s.worldDir, "moderators.txt")
		if verb == "/mods" {
			s.mu.RLock()
			keys := make([]string, 0, len(s.modKeys))
			for k := range s.modKeys {
				keys = append(keys, k[:minInt(12, len(k))])
			}
			s.mu.RUnlock()
			sort.Strings(keys)
			s.whisper(cc, fmt.Sprintf("Moderators of this world (%d): %s", len(keys), strings.Join(keys, ", ")))
			return
		}
		if len(args) != 1 {
			s.whisper(cc, "Usage: "+verb+" <nick|pubkey>")
			return
		}
		s.mu.Lock()
		target := s.resolvePlayerKeyLocked(args[0])
		if target == "" && verb == "/delmod" {
			for k := range s.modKeys {
				if strings.HasPrefix(k, strings.ToLower(args[0])) {
					target = k
				}
			}
		}
		if target == "" {
			s.mu.Unlock()
			s.whisper(cc, "No player matches "+sanitizeControlChars(args[0], 40)+".")
			return
		}
		if verb == "/addmod" {
			if !s.modKeys[target] {
				s.modKeys[target] = true
				if f, err := os.OpenFile(modsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
					_, _ = fmt.Fprintf(f, "%s # added at %s\n", target, time.Now().UTC().Format(time.RFC3339))
					_ = f.Close()
				}
				s.modsModTime = fileModTime(modsPath)
			}
			s.mu.Unlock()
			s.whisper(cc, target[:12]+" is now a moderator of this world (can /kick, /mute, /unmute, /reports).")
			return
		}
		wasMod := s.modKeys[target]
		delete(s.modKeys, target)
		removeTokenFromFlatFile(modsPath, target)
		s.modsModTime = fileModTime(modsPath)
		s.mu.Unlock()
		if wasMod {
			s.whisper(cc, target[:12]+" is no longer a moderator.")
		} else {
			s.whisper(cc, "That player wasn't a moderator.")
		}
	}
}

// whisper sends a private server message to one player.
func (s *Rektor87Server) whisper(cc *ClientConn, text string) {
	cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: text, Timestamp: time.Now().Unix()}, false)
}

// resolvePlayerKeyLocked turns a full key, a key prefix, or the nick of someone in
// this world (or of one of its admins) into a public key. "" when nothing matches.
func (s *Rektor87Server) resolvePlayerKeyLocked(q string) string {
	q = strings.ToLower(strings.TrimSpace(q))
	if isValidHex64(q) {
		return q
	}
	if len(q) < 2 {
		return ""
	}
	for pub, peer := range s.clients {
		if strings.EqualFold(peer.nick, q) {
			return strings.ToLower(pub)
		}
	}
	for pub := range s.clients {
		if strings.HasPrefix(strings.ToLower(pub), q) {
			return strings.ToLower(pub)
		}
	}
	for pub := range s.adminKeys {
		if strings.HasPrefix(pub, q) {
			return pub
		}
	}
	return ""
}

// worldsSummary is the /worlds reply: every world hosted here and how to reach it.
func (s *Rektor87Server) worldsSummary() string {
	all := []*Rektor87Server{s}
	if s.host != nil {
		all = s.host.worlds()
	}
	parts := make([]string, 0, len(all))
	for _, w := range all {
		st := w.statusSnapshot()
		here := ""
		if w == s {
			here = ", you are here"
		}
		parts = append(parts, fmt.Sprintf("%s — %s (%d online%s)", st.Title, w.joinAddress(), st.Online, here))
	}
	out := fmt.Sprintf("Worlds on this server (%d): %s", len(parts), strings.Join(parts, "  |  "))
	if s.host != nil && s.host.worldsDir != "" {
		s.host.main.mu.RLock()
		open := s.host.main.hosting.PlayerWorlds
		s.host.main.mu.RUnlock()
		if open {
			out += "  —  Want your own? /claimworld <name>"
		}
	}
	return out
}

func isHostCommand(txt string) bool {
	for _, c := range []string{"/newworld", "/delworld", "/giveworld", "/takeworld", "/claimworld"} {
		if txt == c || strings.HasPrefix(txt, c+" ") {
			return true
		}
	}
	return false
}

// handleHostCommand runs the commands that change which worlds exist and who owns
// them. They work from any world but need a server admin (an admin of the main world).
func (s *Rektor87Server) handleHostCommand(cc *ClientConn, cmd string) {
	pubLower := strings.ToLower(cc.pubKey)
	fields := strings.Fields(cmd)
	verb, args := fields[0], fields[1:]
	if s.host == nil {
		s.sendError(cc, "ERR_FORBIDDEN", "this server hosts a single world")
		return
	}
	serverAdmin := s.isServerAdmin(pubLower)
	// Players may claim a world when the server allows it, and remove a world they own.
	ownsTarget := false
	if verb == "/delworld" && len(args) == 1 {
		if w := s.host.lookup(args[0]); w != nil && w.worldName != "" {
			w.mu.RLock()
			ownsTarget = w.ownerKey == pubLower
			w.mu.RUnlock()
		}
	}
	if !serverAdmin && verb != "/claimworld" && !ownsTarget {
		s.sendError(cc, "ERR_FORBIDDEN", "only admins of the main world can manage worlds")
		return
	}
	log.Printf("[ADMIN AUDIT] by=%s (%s): %s", cc.nick, pubLower[:12], sanitizeControlChars(cmd, 180))
	s.appendAuditLog("WORLD_CMD", cc.nick, cc.pubKey, cmd)

	// The optional player argument is looked up among the players in the caller's world.
	resolve := func(q string) string {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.resolvePlayerKeyLocked(q)
	}
	// "... from <world>" at the end of a command names a template.
	template := ""
	if n := len(args); n >= 2 && strings.EqualFold(args[n-2], "from") {
		template, args = strings.ToLower(args[n-1]), args[:n-2]
	}
	s.host.main.mu.RLock()
	rules := s.host.main.hosting
	s.host.main.mu.RUnlock()

	switch verb {
	case "/claimworld":
		tplHint := ""
		if len(rules.Templates) > 0 {
			tplHint = "  Templates: " + strings.Join(rules.Templates, ", ")
		}
		if !rules.PlayerWorlds && !serverAdmin {
			s.whisper(cc, "This server doesn't let players claim worlds. Ask an admin for one.")
			return
		}
		if len(args) != 1 {
			s.whisper(cc, "Usage: /claimworld <name> [from <template>]  — name uses a-z, 0-9, '-' and '_'."+tplHint)
			return
		}
		if !cc.lastClaimAt.IsZero() && time.Since(cc.lastClaimAt) < claimRetryDelay {
			s.whisper(cc, "Please wait a few seconds before trying again.")
			return
		}
		cc.lastClaimAt = time.Now()
		if owned := s.host.worldsOwnedBy(pubLower); owned >= rules.PerPlayer && !serverAdmin {
			s.whisper(cc, fmt.Sprintf("You already own %d world(s), which is the limit here. Remove one with /delworld <name> first.", owned))
			return
		}
		spec := worldSpec{Owner: pubLower, MaxProps: rules.ClaimedMaxProps, MaxCacheMB: rules.ClaimedMaxCacheMB}
		if template != "" {
			allowed := serverAdmin
			for _, t := range rules.Templates {
				allowed = allowed || t == template
			}
			if spec.Template = s.host.lookup(template); spec.Template == nil || !allowed {
				s.whisper(cc, "That isn't a template you can use."+tplHint)
				return
			}
		}
		name := strings.ToLower(args[0])
		if !serverAdmin && !s.host.allowClaimFrom(cc.ip) {
			s.whisper(cc, "A world was claimed from your connection a moment ago. Try again in a few minutes.")
			return
		}
		w, err := s.host.createWorld(name, spec)
		if err != nil {
			s.host.forgetClaimFrom(cc.ip)
			s.whisper(cc, "Could not create the world: "+err.Error())
			return
		}
		log.Printf("World claimed: %s (%s) by %s (%s)", name, w.worldDir, cc.nick, pubLower[:12])
		s.whisper(cc, fmt.Sprintf("World %q is yours and online — join with %s. You are its admin there (/setmotd, /setenv, /addadmin ...).", name, w.joinAddress()))
	case "/newworld":
		if len(args) < 1 || len(args) > 2 {
			s.whisper(cc, "Usage: /newworld <name> [owner nick|pubkey] [from <world>]  — name uses a-z, 0-9, '-' and '_'")
			return
		}
		name := strings.ToLower(args[0])
		spec := worldSpec{}
		if len(args) == 2 {
			if spec.Owner = resolve(args[1]); spec.Owner == "" {
				s.whisper(cc, "No player here matches "+sanitizeControlChars(args[1], 40)+". Nothing was created.")
				return
			}
		}
		if template != "" {
			if spec.Template = s.host.lookup(template); spec.Template == nil {
				s.whisper(cc, "No world named "+sanitizeControlChars(template, 40)+" to copy from. Type /worlds.")
				return
			}
		}
		w, err := s.host.createWorld(name, spec)
		if err != nil {
			s.whisper(cc, "Could not create the world: "+err.Error())
			return
		}
		msg := fmt.Sprintf("World %q is online — join with %s", name, w.joinAddress())
		if spec.Owner != "" {
			msg += fmt.Sprintf(" (owner %s)", spec.Owner[:12])
		}
		if spec.Template != nil {
			msg += ", copied from " + template
		}
		log.Printf("World created: %s (%s) by %s", name, w.worldDir, cc.nick)
		s.whisper(cc, msg+". Type /addportal "+name+" to link it from here.")
	case "/delworld":
		if len(args) != 1 {
			s.whisper(cc, "Usage: /delworld <name>  — takes the world offline; its folder is kept")
			return
		}
		if strings.EqualFold(args[0], s.worldName) && s.worldName != "" {
			s.whisper(cc, "You are standing in that world. Go to another world first.")
			return
		}
		kept, err := s.host.closeWorld(args[0])
		if err != nil && kept == "" {
			s.whisper(cc, "Could not remove the world: "+err.Error())
			return
		}
		if !serverAdmin {
			s.host.pruneRemovedWorlds(16)
		}
		log.Printf("World removed: %s (folder kept at %s) by %s", strings.ToLower(args[0]), kept, cc.nick)
		s.whisper(cc, fmt.Sprintf("World %q is offline. Its files are kept on the server in %s.", strings.ToLower(args[0]), filepath.Base(kept)))
	case "/giveworld", "/takeworld":
		if len(args) != 2 {
			s.whisper(cc, "Usage: "+verb+" <world> <nick|pubkey>")
			return
		}
		w := s.host.lookup(args[0])
		if w == nil {
			s.whisper(cc, "No world named "+sanitizeControlChars(args[0], 40)+" here. Type /worlds.")
			return
		}
		target := resolve(args[1])
		if target == "" && verb == "/takeworld" {
			w.mu.RLock()
			target = w.resolvePlayerKeyLocked(args[1])
			w.mu.RUnlock()
		}
		if target == "" {
			s.whisper(cc, "No player here matches "+sanitizeControlChars(args[1], 40)+". Use their full public key if they are elsewhere.")
			return
		}
		wname := w.worldName
		if wname == "" {
			wname = "main"
		}
		w.mu.Lock()
		var err error
		if verb == "/giveworld" {
			err = w.addAdminKeyLocked(target)
		} else {
			err = w.removeAdminKeyLocked(target)
		}
		w.mu.Unlock()
		switch {
		case err != nil:
			s.whisper(cc, err.Error())
		case verb == "/giveworld":
			s.whisper(cc, fmt.Sprintf("%s is now an admin of world %q (and only that world).", target[:12], wname))
		default:
			s.whisper(cc, fmt.Sprintf("%s is no longer an admin of world %q.", target[:12], wname))
		}
	}
}

// siblingWorlds lists the other worlds hosted alongside this one.
func (s *Rektor87Server) siblingWorlds() []*Rektor87Server {
	if s.host == nil {
		return nil
	}
	all := s.host.worlds()
	out := make([]*Rektor87Server, 0, len(all))
	for _, w := range all {
		if w != s {
			out = append(out, w)
		}
	}
	return out
}

// isServerAdmin reports whether a key administers the whole server (the main world).
func (s *Rektor87Server) isServerAdmin(pubLower string) bool {
	root := s
	if s.host != nil {
		root = s.host.main
	}
	root.mu.RLock()
	defer root.mu.RUnlock()
	return root.adminKeys[pubLower]
}

// joinAddress is what a player types to reach this world: host:port[/name].
func (s *Rektor87Server) joinAddress() string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(s.worldURL, "https://"), "http://"), "/world.toml")
}

// worldRouter sends each request to the world named by the first path segment
// (host:port/<name>/...), or to the main world when no hosted world has that name.
type worldRouter struct {
	host *worldHost
}

func (rt *worldRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	seg, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	rt.host.mu.RLock()
	sub, ok := rt.host.subs[seg]
	rt.host.mu.RUnlock()
	if !ok {
		rt.host.main.handleRoot(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/"+seg+"/") && !websocket.IsWebSocketUpgrade(r) {
		// "/arena" -> "/arena/" so relative links on the world's pages resolve.
		target := "/" + seg + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}
	r2 := r.Clone(r.Context())
	r2.URL.Path = "/" + rest
	r2.URL.RawPath = ""
	sub.handleRoot(w, r2)
}

// syncInheritedAdmins copies the main world's admins into a sub-world, so whoever
// runs the server administers every world it hosts.
func (s *Rektor87Server) syncInheritedAdmins() {
	if s.parent == nil {
		return
	}
	s.parent.mu.RLock()
	keys := make([]string, 0, len(s.parent.adminKeys))
	for k := range s.parent.adminKeys {
		keys = append(keys, k)
	}
	s.parent.mu.RUnlock()
	s.mu.Lock()
	for _, k := range keys {
		s.inheritedAdmins[k] = true
		s.adminKeys[k] = true
	}
	s.mu.Unlock()
}

// logTag labels log lines from sub-worlds (" [arena]"); empty for the main world.
func (s *Rektor87Server) logTag() string {
	if s.worldName == "" {
		return ""
	}
	return " [" + s.worldName + "]"
}

// statusSnapshot is this world's public status, as served at /status.json.
func (s *Rektor87Server) statusSnapshot() StatusResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return StatusResponse{
		ProtoVersion: ProtocolVersion, ServerName: "rektor87", Title: s.worldTitle,
		Domain: s.domain, WorldURL: s.worldURL, PlacementMode: s.placementMode, PoWBits: int(s.powBits.Load()),
		Online: len(s.clients), MaxPlayers: s.maxPlayers, Props: len(s.props), HorrorActive: s.effectiveHorrorActiveLocked(time.Now()),
		MOTD: s.worldMOTD, RadioTitle: s.radioTitle,
		UptimeSec: int64(time.Since(s.startedAt).Seconds()),
	}
}

func (s *Rektor87Server) appendAuditLog(category, actorNick, actorPub, detail string) {
	shortPub := strings.ToLower(strings.TrimSpace(actorPub))
	if len(shortPub) > 12 {
		shortPub = shortPub[:12]
	}
	line := fmt.Sprintf("%s [%s] actor=%q (%s) %s\n",
		time.Now().UTC().Format(time.RFC3339), category, sanitizeControlChars(actorNick, 24), shortPub, sanitizeControlChars(detail, 240))
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	p := filepath.Join(s.worldDir, "audit.log")
	if st, err := os.Stat(p); err == nil && st.Size() > 5*1024*1024 {
		_ = os.Rename(p, p+".1")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		_, _ = f.WriteString(line)
		_ = f.Close()
	}
}

func (s *Rektor87Server) stdinAdminLoop() {
	stat, err := os.Stdin.Stat()
	if err != nil || (stat.Mode()&os.ModeCharDevice) == 0 {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		switch {
		case line == "worlds":
			for _, w := range append([]*Rektor87Server{s}, s.siblingWorlds()...) {
				st := w.statusSnapshot()
				name, mark := w.worldName, ""
				if name == "" {
					name = "main"
				}
				if w == s {
					mark = "  <- console"
				}
				log.Printf("World %-12s %q  players=%d props=%d building=%s  %s%s", name, st.Title, st.Online, st.Props, st.PlacementMode, strings.TrimSuffix(strings.TrimPrefix(st.WorldURL, "http://"), "/world.toml"), mark)
			}
		case strings.HasPrefix(line, "newworld "):
			name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "newworld ")))
			if s.host == nil {
				log.Printf("newworld is not available here")
			} else if w, err := s.host.openWorld(name); err != nil {
				log.Printf("Could not create the world: %v", err)
			} else {
				log.Printf("World %q is online — join with %s (folder %s)", name, w.joinAddress(), w.worldDir)
			}
		case strings.HasPrefix(line, "delworld "):
			name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "delworld ")))
			if s.host == nil {
				log.Printf("delworld is not available here")
			} else if kept, err := s.host.closeWorld(name); err != nil && kept == "" {
				log.Printf("Could not remove the world: %v", err)
			} else {
				if s.worldName == name {
					s = s.host.main
					log.Printf("Console now controls the main world")
				}
				log.Printf("World %q is offline; its folder is kept at %s", name, kept)
			}
		case strings.HasPrefix(line, "world "):
			want := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "world ")))
			var target *Rektor87Server
			for _, w := range append([]*Rektor87Server{s}, s.siblingWorlds()...) {
				if w.worldName == want || (w.worldName == "" && want == "main") {
					target = w
				}
			}
			if target == nil {
				log.Printf("No world named %q here (type: worlds)", want)
			} else {
				s = target
				log.Printf("Console now controls world %q — commands below apply to it", want)
			}
		case line == "help":
			log.Printf("Console commands: worlds | world <name|main> | newworld <name> | delworld <name> | status | peers | debug | verbose | reload | say <msg> | setmotd <text|clear> | setplacement <mode> | backupprops | listbackups | restoreprops <file> | kick <nick|pubkey> | ban <nick|pubkey> | unban <pubkey|ip|hwid> | blockhash <sha256> | unblockhash <sha256> | clearprops")
		case line == "peers":
			s.mu.RLock()
			if len(s.clients) == 0 {
				log.Printf("No peers online.")
			} else {
				for pub, c := range s.clients {
					log.Printf("Peer: nick=%q pub=%s ip=%s pos=(%.1f,%.1f,%.1f)", c.nick, pub[:12], c.ip, c.pos[0], c.pos[1], c.pos[2])
				}
			}
			s.mu.RUnlock()
		case strings.HasPrefix(line, "setplacement "):
			pmArg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "setplacement ")))
			if !isValidPlacementMode(pmArg) {
				log.Printf("Invalid placement mode %q (expected forbid, ephemeral, admin_only, verified_only, or persistent)", pmArg)
			} else {
				s.mu.Lock()
				err := s.updateWorldPlacementLocked(pmArg)
				s.mu.Unlock()
				if err != nil {
					log.Printf("setplacement failed: %v", err)
				} else {
					log.Printf("Updated placement_mode = %s", pmArg)
					s.broadcast("", WireMsg{Type: "WELCOME", ProtoVersion: ProtocolVersion, Channel: pmArg}, false)
				}
			}
		case line == "setmotd" || strings.HasPrefix(line, "setmotd "):
			rawMotd := strings.TrimSpace(strings.TrimPrefix(line, "setmotd"))
			if strings.EqualFold(rawMotd, "clear") || strings.EqualFold(rawMotd, "off") {
				rawMotd = ""
			}
			cleanMotd := sanitizeControlChars(rawMotd, 240)
			s.mu.Lock()
			err := s.updateWorldMOTDLocked(cleanMotd)
			s.mu.Unlock()
			if err != nil {
				log.Printf("setmotd failed: %v", err)
			} else if cleanMotd == "" {
				log.Printf("Cleared world MOTD in world.toml")
			} else {
				log.Printf("Updated world MOTD: %q", cleanMotd)
				s.broadcast("", WireMsg{Type: "CHAT", Nick: "MOTD", Channel: "global", Text: cleanMotd, Timestamp: time.Now().Unix()}, false)
			}
		case line == "listbackups":
			bList, err := s.listPropBackups()
			if err != nil || len(bList) == 0 {
				log.Printf("No backups found in backups/. Run backupprops first.")
			} else {
				log.Printf("Backups (%d): %s", len(bList), strings.Join(bList, ", "))
			}
		case strings.HasPrefix(line, "restoreprops "):
			arg := strings.TrimSpace(strings.TrimPrefix(line, "restoreprops "))
			s.mu.Lock()
			oldIDs, restored, err := s.restorePersistentPropsLocked(arg)
			s.mu.Unlock()
			if err != nil {
				log.Printf("Restore failed: %v", err)
			} else {
				for _, id := range oldIDs {
					s.broadcast("", WireMsg{Type: "PROP_REMOVE", PropID: id}, false)
				}
				for _, pr := range restored {
					s.broadcast("", pr, false)
				}
				log.Printf("Snapshot rollback from backups/%s: previous=%d props -> restored=%d props", filepath.Base(arg), len(oldIDs), len(restored))
			}
		case strings.HasPrefix(line, "unban "):
			tok := strings.TrimSpace(strings.TrimPrefix(line, "unban "))
			s.mu.Lock()
			n := s.removeBanTokenLocked(tok)
			s.mu.Unlock()
			log.Printf("Unban %q -> removed %d entry/entries", tok, n)
		case strings.HasPrefix(line, "blockhash "):
			hArg := strings.TrimSpace(strings.TrimPrefix(line, "blockhash "))
			s.mu.Lock()
			ok := s.addBlockedHashLocked(hArg)
			s.mu.Unlock()
			log.Printf("Blockhash %q -> ok=%v", hArg, ok)
		case strings.HasPrefix(line, "unblockhash "):
			hArg := strings.TrimSpace(strings.TrimPrefix(line, "unblockhash "))
			s.mu.Lock()
			n := s.removeBlockedHashLocked(hArg)
			s.mu.Unlock()
			log.Printf("Unblockhash %q -> removed %d", hArg, n)
		case line == "verbose":
			nv := !s.verbose.Load()
			s.verbose.Store(nv)
			log.Printf("Verbose logging toggled -> %v", nv)
		case line == "debug":
			s.mu.RLock()
			log.Printf("Debug: peers=%d props=%d pending_prop_assemblies=%d prop_cache_bytes=%d admins=%d bans=%d blocked_items=%d",
				len(s.clients), len(s.props), len(s.propAssemblies), s.propCacheDiskUsage(), len(s.adminKeys), len(s.bannedKeys), len(s.blockedItems))
			s.mu.RUnlock()
		case strings.HasPrefix(line, "powbits "):
			var nb int
			if _, err := fmt.Sscanf(strings.TrimPrefix(line, "powbits "), "%d", &nb); err == nil && nb >= 0 && nb <= 24 {
				s.powBits.Store(int32(nb))
				log.Printf("Updated pow_bits = %d", nb)
			} else {
				log.Printf("Usage: powbits <0..24>")
			}
		case line == "status":
			s.mu.RLock()
			log.Printf("Status: title=%q peers=%d props=%d placement=%s pow_bits=%d uptime=%ds",
				s.worldTitle, len(s.clients), len(s.props), s.placementMode, s.powBits.Load(), int64(time.Since(s.startedAt).Seconds()))
			s.mu.RUnlock()
		case line == "reload":
			s.reloadConfigFiles(true)
			log.Printf("Reloaded bans.txt, blocked_items.txt, and world.toml")
		case strings.HasPrefix(line, "say "):
			msg := sanitizeControlChars(strings.TrimPrefix(line, "say "), 240)
			if msg != "" {
				s.broadcast("", WireMsg{Type: "CHAT", Nick: "SERVER", Channel: "global", Text: msg, Timestamp: time.Now().Unix()}, false)
			}
		case line == "backupprops":
			s.mu.Lock()
			fname, err := s.backupPersistentPropsLocked()
			s.mu.Unlock()
			if err != nil {
				log.Printf("Backup failed: %v", err)
			} else {
				log.Printf("Saved prop backup: backups/%s", fname)
			}
		case line == "clearprops":
			s.mu.Lock()
			ids := make([]string, 0, len(s.props))
			for id := range s.props {
				ids = append(ids, id)
			}
			s.props = make(map[string]WireMsg)
			s.savePersistentPropsLocked()
			s.gcUnusedCachedPropsLocked()
			s.mu.Unlock()
			for _, id := range ids {
				s.broadcast("", WireMsg{Type: "PROP_REMOVE", PropID: id}, false)
			}
			log.Printf("Cleared %d props from world", len(ids))
		case strings.HasPrefix(line, "kick ") || strings.HasPrefix(line, "ban "):
			isBan := strings.HasPrefix(line, "ban ")
			q := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "ban "), "kick "))
			qLower := strings.ToLower(q)
			s.mu.Lock()
			var target *ClientConn
			for pub, peer := range s.clients {
				if strings.HasPrefix(strings.ToLower(pub), qLower) || strings.EqualFold(peer.nick, q) {
					target = peer
					break
				}
			}
			if isBan && target != nil {
				s.appendBanKeyLocked(target.pubKey)
				if target.ip != "" {
					s.appendBanIPLocked(target.ip)
				}
				if isValidHex64(target.hwID) {
					s.appendBanHWIDLocked(target.hwID)
				}
			} else if isBan && isValidHex64(qLower) {
				s.appendBanKeyLocked(qLower)
			}
			s.mu.Unlock()
			if target != nil {
				code, act := "ERR_KICKED", "kicked"
				if isBan {
					code, act = "ERR_BANNED", "banned"
				}
				s.sendError(target, code, "you were "+act+" by server console")
				go func(t *ClientConn) { time.Sleep(50 * time.Millisecond); t.close() }(target)
			}
		}
	}
}

func isWitchingHour(t time.Time) bool {
	h := t.Hour()
	return h >= 0 && h < 3
}

func (s *Rektor87Server) effectiveHorrorActiveLocked(now time.Time) bool {
	return s.horrorMode && isWitchingHour(now)
}

func (s *Rektor87Server) updateWorldHorrorModeLocked(enabled bool) error {
	s.horrorMode = enabled
	return s.updateWorldTOMLKeyLocked("rules", "horror_mode", fmt.Sprintf("horror_mode = %v", enabled))
}

func (s *Rektor87Server) scheduledAnnounceTick() {
	s.mu.Lock()
	if len(s.announcements) == 0 || len(s.clients) == 0 {
		s.mu.Unlock()
		return
	}
	cur := s.announcements[s.announceIdx%len(s.announcements)]
	iv := cur.IntervalMin
	if iv <= 0 {
		iv = 15
	}
	if !s.lastAnnounceAt.IsZero() && time.Since(s.lastAnnounceAt) < time.Duration(iv)*time.Minute {
		s.mu.Unlock()
		return
	}
	s.lastAnnounceAt = time.Now()
	s.announceIdx = (s.announceIdx + 1) % len(s.announcements)
	txt := cur.Text
	s.mu.Unlock()
	if txt != "" {
		s.broadcast("", WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: txt, Timestamp: time.Now().Unix()}, false)
	}
}

func (s *Rektor87Server) syncHorrorWindowTick() {
	s.mu.Lock()
	nowActive := s.effectiveHorrorActiveLocked(time.Now())
	prevActive := s.lastHorrorBroadcast
	armed := s.horrorMode
	if nowActive != prevActive {
		s.lastHorrorBroadcast = nowActive
	}
	s.mu.Unlock()
	if nowActive != prevActive {
		val := "false"
		if nowActive {
			val = "true"
		}
		s.broadcast("", WireMsg{Type: "HORROR_UPDATE", Data: val}, false)
		if nowActive {
			log.Printf("Horror mode activated (00:00-03:00 window)")
			s.broadcast("", WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: "It is past midnight (00:00-03:00) — horror mode is now ACTIVE!", Timestamp: time.Now().Unix()}, false)
		} else if armed {
			log.Printf("Horror mode window ended (03:00)")
			s.broadcast("", WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: "03:00 reached — midnight horror mode window has ended.", Timestamp: time.Now().Unix()}, false)
		}
	}
}

func (s *Rektor87Server) watchLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.syncInheritedAdmins()
			s.reloadConfigFiles(false)
			s.syncHorrorWindowTick()
			s.scheduledAnnounceTick()
			s.autoBackupTick()
			s.idleTimeoutTick()
			s.syncFederatedBanFeeds(false)
			s.pruneStaleAssemblies()
		}
	}
}

func (s *Rektor87Server) syncFederatedBanFeeds(force bool) {
	s.mu.RLock()
	enabled := s.federatedBans
	feeds := append([]string(nil), s.banFeeds...)
	lastSync := s.lastFedSyncAt
	s.mu.RUnlock()

	if !enabled || len(feeds) == 0 {
		s.mu.Lock()
		s.fedBannedKeys = make(map[string]bool)
		s.mu.Unlock()
		return
	}
	if !force && !lastSync.IsZero() && time.Since(lastSync) < 60*time.Second {
		return
	}
	httpClient := &http.Client{Timeout: 5 * time.Second}
	merged := make(map[string]bool)
	for _, rawURL := range feeds {
		u := strings.TrimSpace(rawURL)
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		resp, err := httpClient.Get(u)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || readErr != nil {
			continue
		}
		var parsed struct {
			Bans []string `json:"bans"`
		}
		if json.Unmarshal(body, &parsed) == nil && len(parsed.Bans) > 0 {
			for _, k := range parsed.Bans {
				kl := strings.ToLower(strings.TrimSpace(k))
				if isValidHex64(kl) {
					merged[kl] = true
				}
			}
			continue
		}
		for _, line := range strings.Split(string(body), "\n") {
			clean := strings.TrimSpace(line)
			if clean == "" || strings.HasPrefix(clean, "#") {
				continue
			}
			fields := strings.Fields(clean)
			if len(fields) > 0 && isValidHex64(strings.ToLower(fields[0])) {
				merged[strings.ToLower(fields[0])] = true
			}
		}
	}
	s.mu.Lock()
	s.lastFedSyncAt = time.Now()
	s.fedBannedKeys = merged
	var toKick []*ClientConn
	if s.federatedBans {
		for pub, cc := range s.clients {
			if merged[strings.ToLower(pub)] {
				toKick = append(toKick, cc)
			}
		}
	}
	s.mu.Unlock()
	for _, cc := range toKick {
		s.sendError(cc, "ERR_BANNED", "public key matched an active federated ban feed")
		go func(t *ClientConn) { time.Sleep(50 * time.Millisecond); t.close() }(cc)
	}
}

func fileModTime(path string) time.Time {
	if st, err := os.Stat(path); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}

func (s *Rektor87Server) reloadConfigFiles(force bool) {
	bansPath := filepath.Join(s.worldDir, "bans.txt")
	ipBansPath := filepath.Join(s.worldDir, "banned_ips.txt")
	hwBansPath := filepath.Join(s.worldDir, "banned_hwids.txt")
	blockedPath := filepath.Join(s.worldDir, "blocked_items.txt")
	buildersPath := filepath.Join(s.worldDir, "builders.txt")
	tomlPath := filepath.Join(s.worldDir, "world.toml")

	bMod, ipMod, hwMod, iMod, bldMod, tMod := fileModTime(bansPath), fileModTime(ipBansPath), fileModTime(hwBansPath), fileModTime(blockedPath), fileModTime(buildersPath), fileModTime(tomlPath)

	s.mu.Lock()
	var toKick []*ClientConn
	if force || !bMod.Equal(s.bansModTime) {
		s.bansModTime = bMod
		s.bannedKeys = loadFlatSet(bansPath)
		for pub, cc := range s.clients {
			if s.bannedKeys[strings.ToLower(pub)] {
				toKick = append(toKick, cc)
			}
		}
	}
	if force || !ipMod.Equal(s.ipBansModTime) {
		s.ipBansModTime = ipMod
		s.bannedIPs = loadFlatSet(ipBansPath)
		for _, cc := range s.clients {
			if cc.ip != "" && s.bannedIPs[cc.ip] {
				toKick = append(toKick, cc)
			}
		}
	}
	if force || !hwMod.Equal(s.hwBansModTime) {
		s.hwBansModTime = hwMod
		s.bannedHWIDs = loadFlatSet(hwBansPath)
		for _, cc := range s.clients {
			if cc.hwID != "" && s.bannedHWIDs[strings.ToLower(cc.hwID)] {
				toKick = append(toKick, cc)
			}
		}
	}
	if force || !iMod.Equal(s.blockedModTime) {
		s.blockedModTime = iMod
		s.blockedItems = loadFlatSet(blockedPath)
	}
	if force || !bldMod.Equal(s.buildersModTime) {
		s.buildersModTime = bldMod
		s.builderKeys = loadFlatSet(buildersPath)
	}
	modsPath := filepath.Join(s.worldDir, "moderators.txt")
	if mMod := fileModTime(modsPath); force || !mMod.Equal(s.modsModTime) {
		s.modsModTime = mMod
		s.modKeys = loadFlatSet(modsPath)
	}
	if force || !tMod.Equal(s.tomlModTime) {
		s.tomlModTime = tMod
		var wc WorldConfigTOML
		if raw, err := os.ReadFile(tomlPath); err == nil {
			_, decErr := toml.Decode(string(raw), &wc)
			if decErr != nil {
				log.Printf("WARNING: world.toml has a syntax error, keeping the previous settings: %v", decErr)
			}
			if decErr == nil {
				if strings.TrimSpace(wc.World.Title) != "" {
					s.worldTitle = strings.TrimSpace(wc.World.Title)
				}
				s.worldMOTD = sanitizeControlChars(wc.World.MOTD, 240)
				if finiteVec3(wc.World.Spawn) {
					s.worldSpawn = append([]float32(nil), wc.World.Spawn...)
				}
				s.radioURL = strings.TrimSpace(wc.Audio.StreamURL)
				s.radioTitle = sanitizeControlChars(wc.Audio.Title, 48)
				var loadedPortals []WorldPortal
				for pIdx, wp := range wc.Portals {
					if pIdx >= 64 {
						break
					}
					u := strings.TrimSpace(wp.URL)
					if u == "" || !finiteVec3(wp.Pos) {
						continue
					}
					rad := wp.Radius
					if rad <= 0 {
						rad = 1.6
					}
					loadedPortals = append(loadedPortals, WorldPortal{
						Name:   sanitizeControlChars(wp.Name, 40),
						URL:    u,
						Pos:    []float32{wp.Pos[0], wp.Pos[1], wp.Pos[2]},
						Radius: rad,
					})
				}
				s.worldPortals = loadedPortals
				admins := make(map[string]bool, len(s.cliAdmins)+len(wc.Rules.Admins))
				for k := range s.cliAdmins {
					admins[k] = true
				}
				for _, k := range wc.Rules.Admins {
					kl := strings.ToLower(strings.TrimSpace(k))
					if isValidHex64(kl) {
						admins[kl] = true
					}
				}
				s.tomlAdmins = make(map[string]bool)
				for _, k := range wc.Rules.Admins {
					if k = strings.ToLower(strings.TrimSpace(k)); isValidHex64(k) {
						s.tomlAdmins[k] = true
					}
				}
				for k := range s.inheritedAdmins {
					admins[k] = true
				}
				s.adminKeys = admins
				if len(s.adminKeys) > 0 || len(s.cliAdmins) > 0 || s.parent != nil {
					s.firstAdminClaimed = true
				} else if _, err := os.Stat(filepath.Join(s.worldDir, ".first_admin_claimed")); err == nil {
					s.firstAdminClaimed = true
				}
				if !s.placementExplicit {
					if pm := strings.ToLower(strings.TrimSpace(wc.Rules.PlacementMode)); isValidPlacementMode(pm) {
						s.placementMode = pm
					}
				}
				var validAnns []struct {
					Text        string
					IntervalMin int
				}
				for _, a := range wc.Announcements {
					if clean := sanitizeControlChars(a.Text, 240); clean != "" {
						iv := a.IntervalMin
						if iv <= 0 {
							iv = 15
						}
						validAnns = append(validAnns, struct {
							Text        string
							IntervalMin int
						}{Text: clean, IntervalMin: iv})
					}
				}
				s.announcements = validAnns
				if wc.Rules.FederatedBans != nil {
					s.federatedBans = *wc.Rules.FederatedBans
				}
				if wc.Rules.MaxPlayers >= 0 {
					s.maxPlayers = wc.Rules.MaxPlayers
				}
				s.ownerKey = ""
				if o := strings.ToLower(strings.TrimSpace(wc.World.Owner)); isValidHex64(o) {
					s.ownerKey = o
				}
				s.hosting = hostingRules{
					PlayerWorlds: wc.Hosting.PlayerWorlds, PerPlayer: clampInt(wc.Hosting.WorldsPerPlayer, 0, maxHostedWorlds),
					ClaimedMaxProps: clampInt(wc.Hosting.ClaimedMaxProps, 0, 4096), ClaimedMaxCacheMB: clampInt(wc.Hosting.ClaimedMaxCacheMB, 0, 16384),
				}
				if s.hosting.PerPlayer == 0 {
					s.hosting.PerPlayer = 1
				}
				for _, t := range wc.Hosting.Templates {
					if t = strings.ToLower(strings.TrimSpace(t)); t == "main" || worldNameRe.MatchString(t) {
						s.hosting.Templates = append(s.hosting.Templates, t)
					}
				}
				s.maxProps = clampInt(wc.Rules.MaxProps, 0, 4096)
				s.maxPropsPerPlayer = clampInt(wc.Rules.MaxPropsPerPlayer, 0, 4096)
				s.maxCacheBytes = int64(clampInt(wc.Rules.MaxCacheMB, 0, 16384)) * 1024 * 1024
				if wc.Rules.HorrorMode != nil {
					s.horrorMode = *wc.Rules.HorrorMode
				}
				if wc.Rules.BackupIntervalMin > 0 {
					s.backupIntervalMin = wc.Rules.BackupIntervalMin
				} else if s.backupIntervalMin <= 0 {
					s.backupIntervalMin = 30
				}
				if wc.Rules.IdleTimeoutMin >= 0 {
					s.idleTimeoutMin = wc.Rules.IdleTimeoutMin
				}
				if wc.Rules.AnnounceJoins != nil {
					s.announceJoins = *wc.Rules.AnnounceJoins
				}
				s.lastHorrorBroadcast = s.effectiveHorrorActiveLocked(time.Now())
				var cleanFeeds []string
				for _, fu := range wc.Rules.BanFeeds {
					fu = strings.TrimSpace(fu)
					if strings.HasPrefix(fu, "http://") || strings.HasPrefix(fu, "https://") {
						cleanFeeds = append(cleanFeeds, fu)
					}
				}
				s.banFeeds = cleanFeeds

				activeBaked := make(map[string]bool)
				for idx, bp := range wc.Props {
					hLower := strings.ToLower(strings.TrimSpace(bp.Hash))
					if !isValidHex64(hLower) || !finiteVec3(bp.Pos) {
						continue
					}
					if s.blockedItems[hLower] || s.blockedItems[bp.Hash] {
						continue
					}
					propID := sanitizeControlChars(bp.ID, 48)
					if propID == "" {
						propID = fmt.Sprintf("baked_%d_%s", idx, hLower[:8])
					} else if !strings.HasPrefix(propID, "baked_") {
						propID = "baked_" + propID
					}
					scale := bp.Scale
					if math.IsNaN(float64(scale)) || math.IsInf(float64(scale), 0) || scale <= 0 {
						scale = 1.0
					} else if scale > 25.0 {
						scale = 25.0
					}
					owner := strings.ToLower(strings.TrimSpace(bp.Owner))
					if !isValidHex64(owner) {
						owner = "0000000000000000000000000000000000000000000000000000000000000000"
					}
					activeBaked[propID] = true
					s.props[propID] = WireMsg{
						Type: "PROP_SPAWN", PropID: propID, PubKey: owner, Hash: hLower, Text: sanitizeControlChars(bp.Text, 80),
						Pos: []float32{bp.Pos[0], bp.Pos[1], bp.Pos[2]},
						Yaw: sanitizeFiniteFloat(bp.Yaw), Pitch: sanitizeFiniteFloat(bp.Pitch), Roll: sanitizeFiniteFloat(bp.Roll),
						Scale: scale, AnimClip: bp.AnimClip,
					}
				}
				for id := range s.props {
					if strings.HasPrefix(id, "baked_") && !activeBaked[id] {
						delete(s.props, id)
					}
				}
			}
		}
	}
	s.mu.Unlock()

	for _, cc := range toKick {
		s.sendError(cc, "ERR_BANNED", "public key was banned on this server")
		go func(t *ClientConn) { time.Sleep(50 * time.Millisecond); t.close() }(cc)
	}
}

func (s *Rektor87Server) shutdown() {
	s.mu.Lock()
	s.savePersistentPropsLocked()
	peers := make([]*ClientConn, 0, len(s.clients))
	for _, c := range s.clients {
		peers = append(peers, c)
	}
	s.clients = make(map[string]*ClientConn)
	s.mu.Unlock()
	for _, p := range peers {
		p.close()
	}
}

func ensureWorldDir(dir, addr, domain, placement string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Join(dir, "prop_cache"), 0755)
	envPath := filepath.Join(dir, "environment.glb")
	if _, err := os.Stat(envPath); os.IsNotExist(err) {
		if err := os.WriteFile(envPath, buildPlazaGLB(32.0, 0.25, 32.0), 0644); err != nil {
			return err
		}
	}
	luaPath := filepath.Join(dir, "world.lua")
	if _, err := os.Stat(luaPath); os.IsNotExist(err) {
		starterLua := `local greeted = false
function on_tick(dt)
    local x, y, z = world.player_pos()
    world.set_hud(string.format("REKTOR87 // POS: %.1f, %.1f, %.1f", x, y, z))
    if not greeted then
        greeted = true
        world.notify("Welcome to rektor87 dedicated server!")
    end
end

-- More you can do (see "World scripting" in the README):
--
-- world.add_zone("lift", 0, 2, -8, 2.5)          -- a 2.5 m zone
-- function on_zone_enter(name)
--     if name == "lift" then
--         world.play_sound("sounds/ding.ogg")     -- a file in this world folder
--         world.teleport(0, 20, -8)
--     end
-- end
--
-- function on_interact(prop_id, who)              -- a player pressed E on a prop
--     local door = world.find_prop("door")        -- first prop whose label contains "door"
--     if prop_id == door then world.show_prop(door, false) end
-- end
`
		_ = os.WriteFile(luaPath, []byte(starterLua), 0644)
	}
	tomlPath := filepath.Join(dir, "world.toml")
	if _, err := os.Stat(tomlPath); os.IsNotExist(err) {
		starterToml := `[world]
title = "Rektor87 Dedicated World"
motd = "Welcome to rektor87! Press [F1] for controls or [T] for chat."
spawn = [0.0, 2.0, 10.0]

[assets]
environment = "environment.glb"
script = "world.lua"

[rules]
placement_mode = "` + placement + `"
max_avatar_mb = 24
max_item_mb = 20
admins = []
# Limits for this world (uncomment to change the defaults):
# max_props = 512              # props in the whole world
# max_props_per_player = 32    # props one player may own
# max_cache_mb = 512           # disk space for uploaded prop files
`
		_ = os.WriteFile(tomlPath, []byte(starterToml), 0644)
	}
	for _, fn := range []string{"bans.txt", "banned_ips.txt", "banned_hwids.txt", "blocked_items.txt", "builders.txt", "moderators.txt"} {
		p := filepath.Join(dir, fn)
		if _, err := os.Stat(p); os.IsNotExist(err) {
			_ = os.WriteFile(p, []byte("# One entry per line\n"), 0644)
		}
	}
	return nil
}

func buildPlazaGLB(w, h, d float32) []byte {
	var pos, norm, col []float32
	var idx []uint16
	minV := [3]float32{1e9, 1e9, 1e9}
	maxV := [3]float32{-1e9, -1e9, -1e9}
	addQuad := func(p0, p1, p2, p3, n [3]float32, c [4]float32) {
		base := uint16(len(pos) / 3)
		for _, p := range [4][3]float32{p0, p1, p2, p3} {
			pos = append(pos, p[0], p[1], p[2])
			norm = append(norm, n[0], n[1], n[2])
			col = append(col, c[0], c[1], c[2], c[3])
			for k := 0; k < 3; k++ {
				if p[k] < minV[k] {
					minV[k] = p[k]
				}
				if p[k] > maxV[k] {
					maxV[k] = p[k]
				}
			}
		}
		idx = append(idx, base, base+1, base+2, base, base+2, base+3)
	}
	addBox := func(cx, cy, cz, sx, sy, sz float32, cTop, cSide [4]float32) {
		hx, hy, hz := sx/2, sy/2, sz/2
		x0, x1, y0, y1, z0, z1 := cx-hx, cx+hx, cy-hy, cy+hy, cz-hz, cz+hz
		addQuad([3]float32{x0, y1, z1}, [3]float32{x1, y1, z1}, [3]float32{x1, y1, z0}, [3]float32{x0, y1, z0}, [3]float32{0, 1, 0}, cTop)
		addQuad([3]float32{x0, y0, z0}, [3]float32{x1, y0, z0}, [3]float32{x1, y0, z1}, [3]float32{x0, y0, z1}, [3]float32{0, -1, 0}, cSide)
		addQuad([3]float32{x0, y0, z1}, [3]float32{x1, y0, z1}, [3]float32{x1, y1, z1}, [3]float32{x0, y1, z1}, [3]float32{0, 0, 1}, cSide)
		addQuad([3]float32{x1, y0, z0}, [3]float32{x0, y0, z0}, [3]float32{x0, y1, z0}, [3]float32{x1, y1, z0}, [3]float32{0, 0, -1}, cSide)
		addQuad([3]float32{x1, y0, z1}, [3]float32{x1, y0, z0}, [3]float32{x1, y1, z0}, [3]float32{x1, y1, z1}, [3]float32{1, 0, 0}, cSide)
		addQuad([3]float32{x0, y0, z0}, [3]float32{x0, y0, z1}, [3]float32{x0, y1, z1}, [3]float32{x0, y1, z0}, [3]float32{-1, 0, 0}, cSide)
	}
	deckTop := [4]float32{0.10, 0.13, 0.19, 1.0}
	deckSide := [4]float32{0.06, 0.08, 0.12, 1.0}
	cyanGlow := [4]float32{0.15, 0.85, 0.95, 1.0}
	goldTrim := [4]float32{0.95, 0.72, 0.20, 1.0}
	pillarBody := [4]float32{0.16, 0.20, 0.28, 1.0}

	addBox(0, -h/2, 0, w, h, d, deckTop, deckSide)
	hw, hd := w/2, d/2
	addBox(0, 0.03, -hd+0.2, w, 0.06, 0.35, cyanGlow, cyanGlow)
	addBox(0, 0.03, hd-0.2, w, 0.06, 0.35, cyanGlow, cyanGlow)
	addBox(-hw+0.2, 0.03, 0, 0.35, 0.06, d, cyanGlow, cyanGlow)
	addBox(hw-0.2, 0.03, 0, 0.35, 0.06, d, cyanGlow, cyanGlow)
	addBox(0, 0.11, 0, 7.5, 0.22, 7.5, [4]float32{0.14, 0.18, 0.26, 1.0}, cyanGlow)
	addBox(0, 0.33, 0, 4.2, 0.22, 4.2, [4]float32{0.18, 0.23, 0.33, 1.0}, goldTrim)

	offX, offZ := hw-2.2, hd-2.2
	for _, c := range [4][2]float32{{-offX, -offZ}, {offX, -offZ}, {-offX, offZ}, {offX, offZ}} {
		addBox(c[0], 2.4, c[1], 1.1, 4.8, 1.1, pillarBody, pillarBody)
		addBox(c[0], 5.05, c[1], 1.25, 0.45, 1.25, cyanGlow, cyanGlow)
	}

	vCount := len(pos) / 3
	pBytes := make([]byte, len(pos)*4)
	for i, v := range pos {
		binary.LittleEndian.PutUint32(pBytes[i*4:], math.Float32bits(v))
	}
	nBytes := make([]byte, len(norm)*4)
	for i, v := range norm {
		binary.LittleEndian.PutUint32(nBytes[i*4:], math.Float32bits(v))
	}
	cBytes := make([]byte, len(col)*4)
	for i, v := range col {
		binary.LittleEndian.PutUint32(cBytes[i*4:], math.Float32bits(v))
	}
	iBytes := make([]byte, len(idx)*2)
	for i, id := range idx {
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
			map[string]int{"buffer": 0, "byteOffset": iOff, "byteLength": len(idx) * 2, "target": 34963},
		},
		"accessors": []any{
			map[string]any{"bufferView": 0, "componentType": 5126, "count": vCount, "type": "VEC3", "min": []float32{minV[0], minV[1], minV[2]}, "max": []float32{maxV[0], maxV[1], maxV[2]}},
			map[string]any{"bufferView": 1, "componentType": 5126, "count": vCount, "type": "VEC3"},
			map[string]any{"bufferView": 2, "componentType": 5126, "count": vCount, "type": "VEC4"},
			map[string]any{"bufferView": 3, "componentType": 5123, "count": len(idx), "type": "SCALAR"},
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

func (s *Rektor87Server) announceLoop(ctx context.Context) {
	httpClient := &http.Client{Timeout: 8 * time.Second}
	s.postStatusPing(httpClient)
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.postStatusPing(httpClient)
		}
	}
}

// parseAnnounceTargets turns the -announce value into directory endpoints. A bare
// server address ("http://dir.example:7777") means that server's /directory.json.
func parseAnnounceTargets(raw string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		u, err := url.Parse(part)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid -announce URL %q (expected http://host:port or https://host)", part)
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = "/directory.json"
		}
		if target := u.String(); !seen[target] {
			seen[target] = true
			out = append(out, target)
		}
	}
	if len(out) > 8 {
		return nil, fmt.Errorf("-announce accepts at most 8 directories")
	}
	return out, nil
}

func (s *Rektor87Server) postStatusPing(client *http.Client) {
	if len(s.announceURLs) == 0 {
		return
	}
	payload := s.statusSnapshot()
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	for _, target := range s.announceURLs {
		problem := ""
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", fmt.Sprintf("rektor87/%d", ProtocolVersion))
		if resp, err := client.Do(req); err != nil {
			problem = err.Error()
		} else {
			if resp.StatusCode >= 300 {
				msg, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
				problem = fmt.Sprintf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
			}
			_ = resp.Body.Close()
		}
		// Only log when the result changes, so a dead directory doesn't fill the log.
		s.mu.Lock()
		was, known := s.announceOK[target]
		s.announceOK[target] = problem == ""
		s.mu.Unlock()
		if problem != "" && (!known || was) {
			log.Printf("Directory %s did not list this world: %s", target, problem)
		} else if problem == "" && (!known || !was) {
			log.Printf("Listed in directory %s", target)
		}
	}
}

// announcerOwnsWorld reports whether a directory ping really comes from the world it
// advertises: the host in world_url must resolve to the address the ping came from.
// Without this anyone could fill the public list with fake or hijacked entries.
func announcerOwnsWorld(ctx context.Context, worldURL, remoteIP string) bool {
	u, err := url.Parse(worldURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	remote := net.ParseIP(remoteIP)
	if remote == nil {
		return false
	}
	var addrs []net.IP
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		addrs = []net.IP{ip}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		found, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
		if err != nil {
			return false
		}
		for _, a := range found {
			addrs = append(addrs, a.IP)
		}
	}
	for _, ip := range addrs {
		if ip.Equal(remote) || (ip.IsLoopback() && remote.IsLoopback()) {
			return true
		}
	}
	return false
}

func (s *Rektor87Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp := s.statusSnapshot()
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Rektor87Server) handleDirectory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method == http.MethodPost {
		var ping StatusResponse
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&ping); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		wURL := strings.TrimSpace(ping.WorldURL)
		if !strings.HasPrefix(wURL, "http://") && !strings.HasPrefix(wURL, "https://") {
			http.Error(w, "world_url must be http(s)", http.StatusBadRequest)
			return
		}
		ping.ServerName = "rektor87"
		ping.Title = sanitizeControlChars(ping.Title, 64)
		if ping.Title == "" {
			ping.Title = "Untitled World"
		}
		wURL = sanitizeControlChars(wURL, 256)
		if !announcerOwnsWorld(r.Context(), wURL, s.clientIP(r)) {
			http.Error(w, "world_url does not point at the address this request came from", http.StatusForbidden)
			return
		}
		if ping.ProtoVersion != ProtocolVersion {
			http.Error(w, "unsupported protocol version", http.StatusBadRequest)
			return
		}
		ping.WorldURL = wURL
		ping.Domain = sanitizeControlChars(ping.Domain, 64)
		ping.PlacementMode = sanitizeControlChars(ping.PlacementMode, 24)
		ping.MOTD = sanitizeControlChars(ping.MOTD, 240)
		ping.RadioTitle = sanitizeControlChars(ping.RadioTitle, 48)
		if ping.MaxPlayers < 0 {
			ping.MaxPlayers = 0
		}
		if ping.UptimeSec < 0 {
			ping.UptimeSec = 0
		}
		if ping.Online < 0 {
			ping.Online = 0
		}
		if ping.Props < 0 {
			ping.Props = 0
		}
		ping.LastSeenUnix = time.Now().Unix()

		s.mu.Lock()
		_, relisting := s.announcedWorlds[wURL]
		sameHost := 0
		if pu, err := url.Parse(wURL); err == nil {
			for other := range s.announcedWorlds {
				if ou, err := url.Parse(other); err == nil && strings.EqualFold(ou.Hostname(), pu.Hostname()) {
					sameHost++
				}
			}
		}
		// One machine may list a handful of worlds (different ports), not the whole table.
		accepted := relisting || (len(s.announcedWorlds) < 256 && sameHost < maxAnnouncedPerHost)
		if accepted {
			s.announcedWorlds[wURL] = ping
		}
		s.mu.Unlock()
		if !accepted {
			http.Error(w, "directory is full", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// This world first, then the other worlds hosted by this process, then worlds
	// that announced themselves. (Snapshots are taken before locking: each takes
	// its own world's lock.)
	now := time.Now().Unix()
	list := []StatusResponse{s.statusSnapshot()}
	local := map[string]bool{strings.ToLower(strings.TrimSpace(s.worldURL)): true}
	for _, sib := range s.siblingWorlds() {
		list = append(list, sib.statusSnapshot())
		local[strings.ToLower(strings.TrimSpace(sib.worldURL))] = true
	}
	for i := range list {
		list[i].LastSeenUnix = now
	}
	pinned := len(list)
	s.mu.Lock()
	for k, entry := range s.announcedWorlds {
		if now-entry.LastSeenUnix > 180 {
			delete(s.announcedWorlds, k)
			continue
		}
		if !local[strings.ToLower(strings.TrimSpace(entry.WorldURL))] {
			list = append(list, entry)
		}
	}
	s.mu.Unlock()
	// Busiest worlds first, then by name, so the list is stable between refreshes.
	sort.SliceStable(list[pinned:], func(i, j int) bool {
		a, b := list[pinned+i], list[pinned+j]
		if a.Online != b.Online {
			return a.Online > b.Online
		}
		return strings.ToLower(a.Title) < strings.ToLower(b.Title)
	})
	_ = json.NewEncoder(w).Encode(DirectoryResponse{Worlds: list})
}

func (s *Rektor87Server) handleLandingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	title, motd, domain, worldURL, placement := s.worldTitle, s.worldMOTD, s.domain, s.worldURL, s.placementMode
	online, props := len(s.clients), len(s.props)
	portals := append([]WorldPortal(nil), s.worldPortals...)
	radioTitle, radioURL := s.radioTitle, s.radioURL
	s.mu.RUnlock()
	uptime := time.Since(s.startedAt).Round(time.Second).String()
	joinAddr := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(worldURL, "https://"), "http://"), "/world.toml")

	// Other worlds hosted by this server, with links to their pages.
	var worldsHTML strings.Builder
	for _, sib := range s.siblingWorlds() {
		st := sib.statusSnapshot()
		href := "/"
		if sib.worldName != "" {
			href = "/" + sib.worldName + "/"
		}
		addr := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(st.WorldURL, "https://"), "http://"), "/world.toml")
		fmt.Fprintf(&worldsHTML, `<li><a href="%s"><strong>%s</strong></a> <span class="mono">(%s)</span> <span class="muted">&mdash; %d online</span></li>`,
			html.EscapeString(href), html.EscapeString(st.Title), html.EscapeString(addr), st.Online)
	}
	worldsBlock := ""
	if worldsHTML.Len() > 0 {
		worldsBlock = `<div style="margin-top:14px;"><strong>Other worlds on this server:</strong><ul>` + worldsHTML.String() + `</ul></div>`
	}

	var portalHTML strings.Builder
	if len(portals) == 0 {
		portalHTML.WriteString(`<li class="muted">No active portals configured in world.toml</li>`)
	} else {
		for _, p := range portals {
			name := html.EscapeString(p.Name)
			if name == "" {
				name = html.EscapeString(p.URL)
			}
			fmt.Fprintf(&portalHTML, `<li><strong>%s</strong> <span class="mono">(%s)</span></li>`, name, html.EscapeString(p.URL))
		}
	}
	motdBlock := ""
	if motd != "" {
		motdBlock = fmt.Sprintf(`<div class="motd">%s</div>`, html.EscapeString(motd))
	}
	radioBlock := `<span class="muted">Off</span>`
	if radioURL != "" {
		rLabel := radioTitle
		if rLabel == "" {
			rLabel = radioURL
		}
		radioBlock = fmt.Sprintf(`<span class="ok">%s</span>`, html.EscapeString(rLabel))
	}
	page := fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — rektor87 Dedicated Server</title>
<style>
:root{color-scheme:dark}body{margin:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#0b0e15;color:#e2e8f0;display:flex;justify-content:center;padding:32px 16px}
.card{max-width:720px;width:100%%;background:#111726;border:1px solid #26354f;border-top:3px solid #38bdf8;border-radius:10px;padding:24px 28px}
h1{margin:0 0 6px;font-size:1.45rem;color:#f8fafc}.sub{color:#38bdf8;font-size:0.9rem;margin-bottom:16px}
.motd{background:#162033;border-left:3px solid #facc15;padding:10px 14px;border-radius:6px;margin-bottom:18px;color:#fef08a}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-bottom:20px}
.stat{background:#0d1320;border:1px solid #1e2b42;border-radius:8px;padding:12px}.stat .k{font-size:0.75rem;color:#94a3b8;text-transform:uppercase}.stat .v{font-size:1.15rem;color:#4ade80;font-weight:700;margin-top:4px}
.join-box{background:#0d1320;border:1px solid #2b4263;border-radius:8px;padding:14px;margin-bottom:18px}.mono{color:#7dd3fc;word-break:break-all;font-size:0.88rem}
.muted{color:#64748b}.ok{color:#4ade80}ul{margin:8px 0 0;padding-left:20px}a{color:#38bdf8;text-decoration:none}
</style></head><body><div class="card">
<h1>%s</h1><div class="sub">rektor87 Dedicated Server &bull; %s &bull; Protocol v%d</div>%s
<div class="grid">
<div class="stat"><div class="k">Peers Online</div><div class="v">%d</div></div>
<div class="stat"><div class="k">World Props</div><div class="v">%d</div></div>
<div class="stat"><div class="k">Placement</div><div class="v">%s</div></div>
<div class="stat"><div class="k">Uptime</div><div class="v">%s</div></div>
</div>
<div class="join-box"><div><strong>Join from the rektor87 client:</strong> <span class="mono">%s</span></div>
<div class="mono" style="margin-top:8px;"><a href="world.toml">world.toml</a> &bull; <a href="status.json">status.json</a> &bull; <a href="directory.json">directory.json</a></div></div>
<div style="margin-bottom:14px;"><strong>World Radio:</strong> %s</div>
<div><strong>Active Portals:</strong><ul>%s</ul></div>%s
</div></body></html>`,
		html.EscapeString(title), html.EscapeString(title), html.EscapeString(domain), ProtocolVersion,
		motdBlock, online, props, html.EscapeString(placement), html.EscapeString(uptime), html.EscapeString(joinAddr), radioBlock, portalHTML.String(), worldsBlock)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(page))
	}
}

func (s *Rektor87Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		s.handleWS(w, r)
		return
	}
	if r.URL.Path == "/status.json" {
		s.handleStatus(w, r)
		return
	}
	if r.URL.Path == "/directory.json" {
		s.handleDirectory(w, r)
		return
	}
	if r.URL.Path == "/index.html" || (r.URL.Path == "/" && r.URL.Query().Get("raw") != "1" && strings.Contains(r.Header.Get("Accept"), "text/html")) {
		s.handleLandingPage(w, r)
		return
	}
	if !s.serveHTTP {
		http.Error(w, "rektor87 dedicated WebSocket endpoint", http.StatusUpgradeRequired)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cleanPath := path.Clean("/" + r.URL.Path)
	if cleanPath == "/" {
		cleanPath = "/world.toml"
	}
	if !isPublicWorldPath(cleanPath) {
		http.NotFound(w, r)
		return
	}
	absWorld, errAbs := filepath.Abs(s.worldDir)
	targetPath := filepath.Join(s.worldDir, filepath.FromSlash(cleanPath))
	absTarget, errT := filepath.Abs(targetPath)
	if errAbs != nil || errT != nil || !strings.HasPrefix(absTarget, absWorld+string(filepath.Separator)) {
		http.NotFound(w, r)
		return
	}
	// Regular files only: no directory listings, no following a symlink out of the world folder.
	if st, err := os.Lstat(absTarget); err != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, absTarget)
}

// publicWorldExts is the allowlist of file types the world folder serves over HTTP.
// Everything else in the folder (logs with player IPs, ban lists, prop backups,
// the prop cache, temp files) stays private.
var publicWorldExts = map[string]bool{
	".toml": true, ".glb": true, ".gltf": true, ".bin": true, ".lua": true,
	".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".ktx2": true,
	".ogg": true, ".mp3": true, ".wav": true, ".flac": true,
}

func isPublicWorldPath(cleanPath string) bool {
	segs := strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")
	for i, seg := range segs {
		lower := strings.ToLower(seg)
		if seg == "" || strings.HasPrefix(seg, ".") {
			return false
		}
		if i < len(segs)-1 && (lower == "prop_cache" || lower == "backups") {
			return false
		}
	}
	return publicWorldExts[strings.ToLower(path.Ext(segs[len(segs)-1]))]
}

func (s *Rektor87Server) propCachePath(hash string) string {
	return filepath.Join(s.worldDir, "prop_cache", strings.ToLower(hash)+".glb")
}

func (s *Rektor87Server) resolveCachedPropFile(hash string) (string, bool) {
	if !isValidHex64(hash) {
		return "", false
	}
	hLower := strings.ToLower(hash)
	for _, p := range []string{s.propCachePath(hLower), filepath.Join(s.worldDir, hLower+".glb")} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() >= 20 && st.Size() <= MaxCachedPropBytes {
			return p, true
		}
	}
	return "", false
}

func (s *Rektor87Server) hasCachedProp(hash string) bool {
	_, ok := s.resolveCachedPropFile(hash)
	return ok
}

func (s *Rektor87Server) propCacheDiskUsage() int64 {
	entries, err := os.ReadDir(filepath.Join(s.worldDir, "prop_cache"))
	if err != nil {
		return 0
	}
	var total int64
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".glb") {
			if info, err := e.Info(); err == nil {
				total += info.Size()
			}
		}
	}
	return total
}

func (s *Rektor87Server) pruneStaleAssemblies() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The per-IP handshake history is only needed for the 10s rate-limit window.
	now := time.Now()
	for ip, stamps := range s.ipHandshakeAt {
		if len(stamps) == 0 || now.Sub(stamps[len(stamps)-1]) > 10*time.Second {
			delete(s.ipHandshakeAt, ip)
		}
	}
	for h, asm := range s.propAssemblies {
		if time.Since(asm.CreatedAt) > 30*time.Second {
			delete(s.propAssemblies, h)
		}
	}
}

func (s *Rektor87Server) gcUnusedCachedPropsLocked() {
	cacheDir := filepath.Join(s.worldDir, "prop_cache")
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	active := make(map[string]bool, len(s.props))
	for _, pr := range s.props {
		active[strings.ToLower(pr.Hash)] = true
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".glb") {
			continue
		}
		h := strings.TrimSuffix(e.Name(), ".glb")
		if !active[h] {
			_ = os.Remove(filepath.Join(cacheDir, e.Name()))
			_ = os.Remove(filepath.Join(cacheDir, e.Name()+".owner"))
		}
	}
}

func (s *Rektor87Server) requestPropCacheFromClient(cc *ClientConn, pubKey, hash string) {
	if !isPersistentPlacement(s.currentPlacement()) {
		return
	}
	hLower := strings.ToLower(hash)
	if !isValidHex64(hLower) || s.hasCachedProp(hLower) {
		return
	}
	s.mu.Lock()
	if _, pending := s.propAssemblies[hLower]; pending {
		s.mu.Unlock()
		return
	}
	s.propAssemblies[hLower] = &AssetAssembler{FromPub: pubKey, Chunks: make(map[int][]byte), CreatedAt: time.Now()}
	s.mu.Unlock()
	cc.enqueueJSON(WireMsg{Type: "REQ_ASSET", TargetPub: pubKey, Hash: hLower}, false)
}

func (s *Rektor87Server) handleCacheChunk(senderPub string, msg WireMsg) bool {
	hLower := strings.ToLower(msg.Hash)
	if !isValidHex64(hLower) || msg.Total <= 0 || msg.Total > 512 || msg.Seq < 0 || msg.Seq >= msg.Total {
		return false
	}
	s.mu.Lock()
	asm, ok := s.propAssemblies[hLower]
	if !ok || !strings.EqualFold(asm.FromPub, senderPub) {
		s.mu.Unlock()
		return false
	}
	if asm.Total == 0 {
		asm.Total = msg.Total
	}
	raw, err := base64.StdEncoding.DecodeString(msg.Data)
	if err != nil {
		s.mu.Unlock()
		return true
	}
	// Bound memory while assembling: reject out-of-range sequence numbers and abort
	// as soon as the upload exceeds the per-prop cap (not only once it is complete).
	if msg.Seq >= asm.Total {
		s.mu.Unlock()
		return true
	}
	asm.Bytes += len(raw) - len(asm.Chunks[msg.Seq])
	if asm.Bytes > MaxCachedPropBytes {
		delete(s.propAssemblies, hLower)
		s.mu.Unlock()
		return true
	}
	asm.Chunks[msg.Seq] = raw
	if len(asm.Chunks) < asm.Total {
		s.mu.Unlock()
		return true
	}
	var full []byte
	for i := 0; i < asm.Total; i++ {
		chunk, exists := asm.Chunks[i]
		if !exists || len(full)+len(chunk) > MaxCachedPropBytes {
			delete(s.propAssemblies, hLower)
			s.mu.Unlock()
			return true
		}
		full = append(full, chunk...)
	}
	delete(s.propAssemblies, hLower)
	s.mu.Unlock()

	if len(full) >= 20 && binary.LittleEndian.Uint32(full[0:4]) == 0x46546C67 &&
		strings.EqualFold(fileSHA256(full), hLower) &&
		s.propCacheDiskUsage()+int64(len(full)) <= s.cacheLimitBytes() {
		_ = os.MkdirAll(filepath.Join(s.worldDir, "prop_cache"), 0755)
		tmpPath := s.propCachePath(hLower) + ".tmp"
		if os.WriteFile(tmpPath, full, 0644) == nil && os.Rename(tmpPath, s.propCachePath(hLower)) == nil {
			_ = os.WriteFile(s.propCachePath(hLower)+".owner", []byte(strings.ToLower(senderPub)+"\n"), 0644)
		}
	}
	return true
}

func (s *Rektor87Server) streamCachedPropToPeer(target *ClientConn, hash string) bool {
	hLower := strings.ToLower(hash)
	p, ok := s.resolveCachedPropFile(hLower)
	if !ok {
		return false
	}
	data, err := os.ReadFile(p)
	if err != nil || len(data) == 0 || len(data) > MaxCachedPropBytes {
		return false
	}
	go func(cc *ClientConn, blob []byte) {
		const chunkSize = 64 * 1024
		total := (len(blob) + chunkSize - 1) / chunkSize
		for i := 0; i < total; i++ {
			end := i*chunkSize + chunkSize
			if end > len(blob) {
				end = len(blob)
			}
			cc.enqueueJSON(WireMsg{
				Type: "ASSET_CHUNK", TargetPub: cc.pubKey, Hash: hLower,
				Seq: i, Total: total, Data: base64.StdEncoding.EncodeToString(blob[i*chunkSize : end]),
			}, false)
			if (i+1)%4 == 0 {
				time.Sleep(2 * time.Millisecond)
			}
		}
	}(target, data)
	return true
}

func (s *Rektor87Server) persistentPropsPath() string {
	return filepath.Join(s.worldDir, "world_props.json")
}

func (s *Rektor87Server) loadPersistentProps() {
	b, err := os.ReadFile(s.persistentPropsPath())
	if err != nil {
		return
	}
	var list []WireMsg
	if json.Unmarshal(b, &list) == nil {
		restored := 0
		for _, pr := range list {
			hLower := strings.ToLower(strings.TrimSpace(pr.Hash))
			if pr.PropID == "" || !isValidHex64(hLower) || !finiteVec3(pr.Pos) || s.blockedItems[hLower] {
				continue
			}
			if strings.HasPrefix(pr.PropID, "baked_") {
				continue // baked props come from world.toml [[props]], not from the save file
			}
			pr.Type, pr.Hash = "PROP_SPAWN", hLower
			pr.PubKey = strings.ToLower(strings.TrimSpace(pr.PubKey))
			pr.Text = sanitizeControlChars(pr.Text, 80)
			if math.IsNaN(float64(pr.Scale)) || math.IsInf(float64(pr.Scale), 0) || pr.Scale <= 0 {
				pr.Scale = 1.0
			}
			s.props[pr.PropID] = pr
			restored++
		}
		log.Printf("Restored %d persistent props", restored)
	} else {
		// Keep the unreadable file around instead of silently overwriting it on the next save.
		bad := s.persistentPropsPath() + ".corrupt"
		_ = os.Rename(s.persistentPropsPath(), bad)
		log.Printf("WARNING: world_props.json is not valid JSON; moved it to %s and starting with no saved props", bad)
	}
}

func (s *Rektor87Server) updateWorldMaxPlayersLocked(maxP int) error {
	if maxP < 0 {
		maxP = 0
	}
	if maxP > 512 {
		maxP = 512
	}
	s.maxPlayers = maxP
	return s.updateWorldTOMLKeyLocked("rules", "max_players", fmt.Sprintf("max_players = %d", maxP))
}

func (s *Rektor87Server) listPropBackups() ([]string, error) {
	backupDir := filepath.Join(s.worldDir, "backups")
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "world_props_") && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

func (s *Rektor87Server) restorePersistentPropsLocked(fname string) ([]string, []WireMsg, error) {
	clean := filepath.Base(strings.TrimSpace(fname))
	if clean == "" || !strings.HasSuffix(clean, ".json") {
		return nil, nil, errors.New("invalid backup filename (expected world_props_*.json)")
	}
	backupPath := filepath.Join(s.worldDir, "backups", clean)
	b, err := os.ReadFile(backupPath)
	if err != nil {
		return nil, nil, err
	}
	var list []WireMsg
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, nil, fmt.Errorf("corrupt backup JSON: %w", err)
	}
	oldIDs := make([]string, 0, len(s.props))
	for id := range s.props {
		oldIDs = append(oldIDs, id)
	}
	s.props = make(map[string]WireMsg)
	var restored []WireMsg
	for _, pr := range list {
		hLower := strings.ToLower(strings.TrimSpace(pr.Hash))
		if pr.PropID == "" || !isValidHex64(hLower) || !finiteVec3(pr.Pos) {
			continue
		}
		if s.blockedItems[hLower] || s.blockedItems[pr.Hash] {
			continue
		}
		pr.Type = "PROP_SPAWN"
		pr.Hash = hLower
		pr.Text = sanitizeControlChars(pr.Text, 80)
		if pr.Scale <= 0 {
			pr.Scale = 1.0
		}
		s.props[pr.PropID] = pr
		restored = append(restored, pr)
	}
	s.savePersistentPropsLocked()
	s.gcUnusedCachedPropsLocked()
	return oldIDs, restored, nil
}

func (s *Rektor87Server) backupPersistentPropsLocked() (string, error) {
	backupDir := filepath.Join(s.worldDir, "backups")
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		return "", err
	}
	list := make([]WireMsg, 0, len(s.props))
	for _, pr := range s.props {
		list = append(list, pr)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return "", err
	}
	fname := fmt.Sprintf("world_props_%s.json", time.Now().Format("20060102_150405"))
	outPath := filepath.Join(backupDir, fname)
	if err := os.WriteFile(outPath, b, 0644); err != nil {
		return "", err
	}
	s.pruneOldBackupsLocked(backupDir, 10)
	return fname, nil
}

func (s *Rektor87Server) pruneOldBackupsLocked(backupDir string, keep int) {
	if keep <= 0 {
		return
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "world_props_") && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return
	}
	for i := 0; i < len(names)-keep; i++ {
		_ = os.Remove(filepath.Join(backupDir, names[i]))
	}
}

func (s *Rektor87Server) idleTimeoutTick() {
	s.mu.Lock()
	idleMin := s.idleTimeoutMin
	if idleMin <= 0 {
		s.mu.Unlock()
		return
	}
	cutoff := time.Duration(idleMin) * time.Minute
	var toKick []*ClientConn
	for pub, cc := range s.clients {
		if s.adminKeys[strings.ToLower(pub)] {
			continue
		}
		if last := cc.lastActiveNano.Load(); last != 0 && time.Since(time.Unix(0, last)) > cutoff {
			toKick = append(toKick, cc)
		}
	}
	s.mu.Unlock()
	for _, cc := range toKick {
		s.sendError(cc, "ERR_IDLE_TIMEOUT", fmt.Sprintf("disconnected after %d min of inactivity", idleMin))
		go func(t *ClientConn) { time.Sleep(50 * time.Millisecond); t.close() }(cc)
	}
}

func (s *Rektor87Server) autoBackupTick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !isPersistentPlacement(s.placementMode) {
		return
	}
	intervalMin := s.backupIntervalMin
	if intervalMin <= 0 {
		intervalMin = 30
	}
	if len(s.props) == 0 || time.Since(s.lastAutoBackupAt) < time.Duration(intervalMin)*time.Minute {
		return
	}
	list := make([]WireMsg, 0, len(s.props))
	for _, pr := range s.props {
		list = append(list, pr)
	}
	b, err := json.Marshal(list)
	if err != nil {
		return
	}
	snapHash := fileSHA256(b)
	if snapHash == s.lastAutoBackupHash {
		s.lastAutoBackupAt = time.Now()
		return
	}
	if fname, err := s.backupPersistentPropsLocked(); err == nil {
		s.lastAutoBackupAt = time.Now()
		s.lastAutoBackupHash = snapHash
		log.Printf("Auto-saved prop backup: backups/%s (%d props)", fname, len(s.props))
	}
}

// tomlHeaderRe matches a table header line: "[rules]" or "[[portals]]", with an
// optional trailing comment. Array values such as "[1, 2]," never match.
var tomlHeaderRe = regexp.MustCompile(`^\[\[?\s*[A-Za-z0-9_."'\-]+\s*\]\]?\s*(#.*)?$`)

func isTOMLHeader(trimmed string) bool {
	return tomlHeaderRe.MatchString(trimmed)
}

// tomlLineKey returns the bare key of a "key = value" line, or "".
func tomlLineKey(trimmed string) string {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return ""
	}
	idx := strings.Index(trimmed, "=")
	if idx <= 0 {
		return ""
	}
	return strings.TrimSpace(trimmed[:idx])
}

// tomlBracketDepth counts unbalanced '[' outside of quoted strings, so a value that
// spans several lines (admins = [ ... ]) can be replaced as one unit.
func tomlBracketDepth(line string) int {
	depth := 0
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return depth
		case c == '[':
			depth++
		case c == ']':
			depth--
		}
	}
	return depth
}

// setTOMLKey replaces "key = ..." inside [section], or inserts it at the end of that
// section, or appends a new [section]. Other lines and comments are left untouched.
func setTOMLKey(lines []string, section, key, formattedLine string) []string {
	header := "[" + section + "]"
	secStart, secEnd := -1, -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if isTOMLHeader(trimmed) {
			if secStart != -1 && secEnd == -1 {
				secEnd = i
				break
			}
			if cut := strings.Index(trimmed, "#"); cut > 0 {
				trimmed = strings.TrimSpace(trimmed[:cut])
			}
			if trimmed == header {
				secStart = i
			}
		}
	}
	if secStart == -1 {
		for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
			lines = lines[:len(lines)-1]
		}
		return append(lines, "", header, formattedLine, "")
	}
	if secEnd == -1 {
		secEnd = len(lines)
	}
	for i := secStart + 1; i < secEnd; i++ {
		if tomlLineKey(strings.TrimSpace(lines[i])) != key {
			continue
		}
		last := i
		for depth := tomlBracketDepth(lines[i]); depth > 0 && last+1 < secEnd; {
			last++
			depth += tomlBracketDepth(lines[last])
		}
		out := append([]string(nil), lines[:i]...)
		out = append(out, formattedLine)
		return append(out, lines[last+1:]...)
	}
	insertAt := secEnd
	for insertAt > secStart+1 && strings.TrimSpace(lines[insertAt-1]) == "" {
		insertAt--
	}
	out := append([]string(nil), lines[:insertAt]...)
	out = append(out, formattedLine)
	return append(out, lines[insertAt:]...)
}

// writeFileAtomic writes via a temp file + rename so a crash can't leave a half-written file.
func writeFileAtomic(path string, data []byte) error {
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func (s *Rektor87Server) updateWorldTOMLKeyLocked(section, key, formattedLine string) error {
	tomlPath := filepath.Join(s.worldDir, "world.toml")
	raw, err := os.ReadFile(tomlPath)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	lines = setTOMLKey(lines, section, key, formattedLine)
	if err := writeFileAtomic(tomlPath, []byte(strings.Join(lines, "\n"))); err != nil {
		return err
	}
	s.tomlModTime = fileModTime(tomlPath)
	return nil
}

func (s *Rektor87Server) updateWorldMOTDLocked(motd string) error {
	s.worldMOTD = motd
	return s.updateWorldTOMLKeyLocked("world", "motd", fmt.Sprintf("motd = %q", motd))
}

func (s *Rektor87Server) updateWorldPlacementLocked(mode string) error {
	s.placementMode = mode
	return s.updateWorldTOMLKeyLocked("rules", "placement_mode", fmt.Sprintf("placement_mode = %q", mode))
}

func (s *Rektor87Server) savePersistentPropsLocked() {
	if !isPersistentPlacement(s.placementMode) {
		return
	}
	list := make([]WireMsg, 0, len(s.props))
	for _, pr := range s.props {
		list = append(list, pr)
	}
	if b, err := json.MarshalIndent(list, "", "  "); err == nil {
		tmpPath := s.persistentPropsPath() + ".tmp"
		if os.WriteFile(tmpPath, b, 0644) == nil {
			_ = os.Rename(tmpPath, s.persistentPropsPath())
		}
	}
}

func (s *Rektor87Server) persistFirstAdminLocked(pubHex string) error {
	pubHex = strings.ToLower(strings.TrimSpace(pubHex))
	if !isValidHex64(pubHex) {
		return errors.New("invalid pubkey")
	}
	_ = os.WriteFile(filepath.Join(s.worldDir, ".first_admin_claimed"), []byte(pubHex+"\n"), 0644)
	return s.addAdminKeyLocked(pubHex)
}

func (s *Rektor87Server) addAdminKeyLocked(pubHex string) error {
	pubHex = strings.ToLower(strings.TrimSpace(pubHex))
	if !isValidHex64(pubHex) {
		return errors.New("invalid 64-char hex Ed25519 public key")
	}
	s.firstAdminClaimed = true
	s.adminKeys[pubHex] = true
	s.tomlAdmins[pubHex] = true
	return s.writeTOMLAdminsLocked()
}

// removeAdminKeyLocked drops an admin that was granted in this world's world.toml.
// Admins from -admin or from the main world can't be removed here.
func (s *Rektor87Server) removeAdminKeyLocked(pubHex string) error {
	pubHex = strings.ToLower(strings.TrimSpace(pubHex))
	if !s.tomlAdmins[pubHex] {
		if s.adminKeys[pubHex] {
			return errors.New("that admin comes from -admin or the main world and can't be removed from this world")
		}
		return errors.New("that key is not an admin of this world")
	}
	delete(s.tomlAdmins, pubHex)
	if !s.cliAdmins[pubHex] && !s.inheritedAdmins[pubHex] {
		delete(s.adminKeys, pubHex)
	}
	return s.writeTOMLAdminsLocked()
}

// writeTOMLAdminsLocked saves this world's own admin list ([rules] admins). Inherited
// and command-line admins are deliberately not written into the file.
func (s *Rektor87Server) writeTOMLAdminsLocked() error {
	keys := make([]string, 0, len(s.tomlAdmins))
	for k := range s.tomlAdmins {
		if isValidHex64(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	quoted := make([]string, len(keys))
	for i, k := range keys {
		quoted[i] = fmt.Sprintf("%q", k)
	}
	return s.updateWorldTOMLKeyLocked("rules", "admins", "admins = ["+strings.Join(quoted, ", ")+"]")
}

func (s *Rektor87Server) updateWorldEnvLocked(envFile string) error {
	clean := strings.TrimLeft(filepath.ToSlash(filepath.Clean("/"+strings.TrimSpace(envFile))), "/")
	if clean == "" || !strings.HasSuffix(strings.ToLower(clean), ".glb") {
		return errors.New("invalid .glb filename")
	}
	fullPath := filepath.Join(s.worldDir, filepath.FromSlash(clean))
	st, err := os.Stat(fullPath)
	if err != nil || st.IsDir() || st.Size() < 20 {
		return fmt.Errorf("file %s not found in world directory", clean)
	}
	return s.updateWorldTOMLKeyLocked("assets", "environment", fmt.Sprintf("environment = %q", clean))
}

func (s *Rektor87Server) updateWorldSpawnLocked(pos []float32) error {
	if !finiteVec3(pos) {
		return errors.New("invalid spawn coordinates")
	}
	s.worldSpawn = []float32{pos[0], pos[1], pos[2]}
	return s.updateWorldTOMLKeyLocked("world", "spawn", fmt.Sprintf("spawn = [%.2f, %.2f, %.2f]", pos[0], pos[1], pos[2]))
}

func (s *Rektor87Server) updateWorldPortalsLocked(portals []WorldPortal) error {
	tomlPath := filepath.Join(s.worldDir, "world.toml")
	raw, err := os.ReadFile(tomlPath)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var out []string
	skipPortalBlock := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[[") && strings.HasSuffix(trimmed, "]]") {
			skipPortalBlock = (trimmed == "[[portals]]")
			if skipPortalBlock {
				continue
			}
		} else if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			skipPortalBlock = false
		}
		if !skipPortalBlock {
			out = append(out, line)
		}
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	for _, p := range portals {
		rad := p.Radius
		if rad <= 0 {
			rad = 1.6
		}
		out = append(out, "", "[[portals]]",
			fmt.Sprintf("name = %q", p.Name),
			fmt.Sprintf("url = %q", p.URL),
			fmt.Sprintf("pos = [%.2f, %.2f, %.2f]", p.Pos[0], p.Pos[1], p.Pos[2]),
			fmt.Sprintf("radius = %.2f", rad),
		)
	}
	out = append(out, "")
	tmpPath := tomlPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(strings.Join(out, "\n")), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, tomlPath); err != nil {
		return err
	}
	s.tomlModTime = fileModTime(tomlPath)
	s.worldPortals = append([]WorldPortal(nil), portals...)
	return nil
}

func (s *Rektor87Server) updateWorldBanFeedsLocked() error {
	tomlPath := filepath.Join(s.worldDir, "world.toml")
	raw, err := os.ReadFile(tomlPath)
	if err != nil {
		return err
	}
	quoted := make([]string, len(s.banFeeds))
	for i, u := range s.banFeeds {
		quoted[i] = fmt.Sprintf("%q", u)
	}
	fedLine := fmt.Sprintf("federated_bans = %v", s.federatedBans)
	feedsLine := "ban_feeds = [" + strings.Join(quoted, ", ") + "]"
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var out []string
	inRules := false
	wroteFed, wroteFeeds := false, false
	flushRules := func() {
		if !wroteFed {
			out = append(out, fedLine)
			wroteFed = true
		}
		if !wroteFeeds {
			out = append(out, feedsLine)
			wroteFeeds = true
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if isTOMLHeader(trimmed) {
			if inRules {
				flushRules()
			}
			inRules = (trimmed == "[rules]")
			out = append(out, line)
			continue
		}
		if inRules && strings.Contains(trimmed, "=") {
			key := strings.TrimSpace(strings.SplitN(trimmed, "=", 2)[0])
			if key == "federated_bans" {
				out = append(out, fedLine)
				wroteFed = true
				continue
			}
			if key == "ban_feeds" {
				out = append(out, feedsLine)
				wroteFeeds = true
				continue
			}
		}
		out = append(out, line)
	}
	if inRules {
		flushRules()
	} else if !wroteFed || !wroteFeeds {
		out = append(out, "", "[rules]")
		flushRules()
	}
	tmpPath := tomlPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(strings.Join(out, "\n")), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, tomlPath); err != nil {
		return err
	}
	s.tomlModTime = fileModTime(tomlPath)
	return nil
}

func (s *Rektor87Server) updateWorldAudioLocked(streamURL, title string) error {
	tomlPath := filepath.Join(s.worldDir, "world.toml")
	raw, err := os.ReadFile(tomlPath)
	if err != nil {
		return err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var out []string
	inAudio := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inAudio = (trimmed == "[audio]")
			if inAudio {
				continue
			}
		}
		if !inAudio {
			out = append(out, line)
		}
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	out = append(out, "", "[audio]", fmt.Sprintf("stream_url = %q", streamURL), fmt.Sprintf("title = %q", title), "")
	tmpPath := tomlPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(strings.Join(out, "\n")), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, tomlPath); err != nil {
		return err
	}
	s.tomlModTime = fileModTime(tomlPath)
	s.radioURL, s.radioTitle = streamURL, title
	return nil
}

func (s *Rektor87Server) addBlockedHashLocked(h string) bool {
	hl := strings.ToLower(strings.TrimSpace(h))
	if !isValidHex64(hl) {
		return false
	}
	if s.blockedItems[hl] {
		return true
	}
	s.blockedItems[hl] = true
	p := filepath.Join(s.worldDir, "blocked_items.txt")
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		_, _ = fmt.Fprintf(f, "%s # blocked at %s\n", hl, time.Now().UTC().Format(time.RFC3339))
		_ = f.Close()
		s.blockedModTime = fileModTime(p)
	}
	return true
}

func (s *Rektor87Server) removeBlockedHashLocked(h string) int {
	hl := strings.ToLower(strings.TrimSpace(h))
	if hl == "" {
		return 0
	}
	delete(s.blockedItems, hl)
	delete(s.blockedItems, strings.TrimSpace(h))
	p := filepath.Join(s.worldDir, "blocked_items.txt")
	n := removeTokenFromFlatFile(p, hl)
	if n > 0 {
		s.blockedModTime = fileModTime(p)
	}
	return n
}

func (s *Rektor87Server) appendBanKeyLocked(pubKey string) {
	pubKey = strings.ToLower(strings.TrimSpace(pubKey))
	if !isValidHex64(pubKey) || s.bannedKeys[pubKey] {
		return
	}
	s.bannedKeys[pubKey] = true
	p := filepath.Join(s.worldDir, "bans.txt")
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		_, _ = fmt.Fprintf(f, "%s # banned at %s\n", pubKey, time.Now().UTC().Format(time.RFC3339))
		_ = f.Close()
		s.bansModTime = fileModTime(p)
	}
}

func (s *Rektor87Server) appendBanIPLocked(ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" || s.bannedIPs[ip] {
		return
	}
	s.bannedIPs[ip] = true
	p := filepath.Join(s.worldDir, "banned_ips.txt")
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		_, _ = fmt.Fprintf(f, "%s # banned at %s\n", ip, time.Now().UTC().Format(time.RFC3339))
		_ = f.Close()
		s.ipBansModTime = fileModTime(p)
	}
}

func (s *Rektor87Server) appendBanHWIDLocked(hwID string) {
	hwID = strings.ToLower(strings.TrimSpace(hwID))
	if !isValidHex64(hwID) || s.bannedHWIDs[hwID] {
		return
	}
	s.bannedHWIDs[hwID] = true
	p := filepath.Join(s.worldDir, "banned_hwids.txt")
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		_, _ = fmt.Fprintf(f, "%s # banned at %s\n", hwID, time.Now().UTC().Format(time.RFC3339))
		_ = f.Close()
		s.hwBansModTime = fileModTime(p)
	}
}

func removeTokenFromFlatFile(path, tokenLower string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var out []string
	removed := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			fields := strings.Fields(trimmed)
			if len(fields) > 0 && strings.ToLower(fields[0]) == tokenLower {
				removed++
				continue
			}
		}
		out = append(out, line)
	}
	if removed > 0 {
		tmp := path + ".tmp"
		if os.WriteFile(tmp, []byte(strings.Join(out, "\n")), 0644) == nil {
			_ = os.Rename(tmp, path)
		}
	}
	return removed
}

func (s *Rektor87Server) removeBanTokenLocked(token string) int {
	tokLower := strings.ToLower(strings.TrimSpace(token))
	if tokLower == "" {
		return 0
	}
	delete(s.bannedKeys, tokLower)
	delete(s.bannedKeys, strings.TrimSpace(token))
	delete(s.bannedIPs, strings.TrimSpace(token))
	delete(s.bannedIPs, tokLower)
	delete(s.bannedHWIDs, tokLower)

	totalRemoved := 0
	for _, item := range []struct {
		path string
		mod  *time.Time
	}{
		{filepath.Join(s.worldDir, "bans.txt"), &s.bansModTime},
		{filepath.Join(s.worldDir, "banned_ips.txt"), &s.ipBansModTime},
		{filepath.Join(s.worldDir, "banned_hwids.txt"), &s.hwBansModTime},
	} {
		if n := removeTokenFromFlatFile(item.path, tokLower); n > 0 {
			totalRemoved += n
			*item.mod = fileModTime(item.path)
		}
	}
	return totalRemoved
}

func (s *Rektor87Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.trustProxy {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if ip := net.ParseIP(first); ip != nil {
				return ip.String()
			}
		}
	}
	return host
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

func isValidPlacementMode(m string) bool {
	switch m {
	case "forbid", "ephemeral", "admin_only", "verified_only", "persistent":
		return true
	}
	return false
}

// isPersistentPlacement reports whether props survive restarts in this mode.
func isPersistentPlacement(m string) bool {
	return m == "persistent" || m == "admin_only" || m == "verified_only"
}

func (s *Rektor87Server) currentPlacement() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.placementMode
}

// isValidPropID accepts the IDs clients generate (hex) plus a few safe separators.
// Anything else is rejected so IDs can be logged and persisted verbatim.
func isValidPropID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// normalizeAvatarHash returns a lowercase 64-char hash, "none", or "" (unset).
func normalizeAvatarHash(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || h == "none" {
		return h
	}
	if !isValidHex64(h) {
		return "none"
	}
	return h
}

func sanitizeFiniteFloat(v float32) float32 {
	if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
		return 0
	}
	return v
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

// challengeDomains lists the host names a login signature may be bound to.
//
// The signature covers "<nonce>:<timestamp>:<host the client dialled>", which is what
// stops another server from relaying our challenge to one of its visitors and logging
// in here as them. That only holds if we refuse names we don't answer to, so when the
// operator set -domain we accept just that name (plus loopback names for connections
// that really come from this machine). Without -domain we can't know our public name
// and fall back to the Host header, as before.
func (s *Rektor87Server) challengeDomains(reqHost, remoteIP string) []string {
	if !s.domainExplicit {
		return []string{s.domain, reqHost, "127.0.0.1", "localhost"}
	}
	domains := []string{s.domain}
	if ip := net.ParseIP(remoteIP); ip != nil && ip.IsLoopback() {
		domains = append(domains, reqHost, "127.0.0.1", "localhost", "::1")
	}
	return domains
}

func (s *Rektor87Server) sendError(cc *ClientConn, code, message string) {
	cc.enqueueJSON(WireMsg{Type: "ERROR", Code: code, Message: message}, false)
}

func (s *Rektor87Server) handleWS(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	nowHS := time.Now()
	s.mu.Lock()
	var recentHS []time.Time
	for _, t0 := range s.ipHandshakeAt[ip] {
		if nowHS.Sub(t0) <= 10*time.Second {
			recentHS = append(recentHS, t0)
		}
	}
	if len(recentHS) >= 12 {
		s.ipHandshakeAt[ip] = recentHS
		s.mu.Unlock()
		http.Error(w, "handshake rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	s.ipHandshakeAt[ip] = append(recentHS, nowHS)
	if s.ipConns[ip] >= 16 {
		s.mu.Unlock()
		http.Error(w, "too many connections from IP", http.StatusTooManyRequests)
		return
	}
	s.ipConns[ip]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.ipConns[ip]--
		if s.ipConns[ip] <= 0 {
			delete(s.ipConns, ip)
		}
		s.mu.Unlock()
	}()

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	cc := newClientConn(conn)
	defer cc.close()
	conn.SetReadLimit(MaxWireFrameBytes)

	nonceBytes := make([]byte, 32)
	_, _ = rand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)
	ts := time.Now().Unix()

	curPoW := int(s.powBits.Load())
	_ = conn.SetWriteDeadline(time.Now().Add(WriteWait))
	if err := conn.WriteJSON(WireMsg{Type: "CHALLENGE", ProtoVersion: ProtocolVersion, Nonce: nonce, Timestamp: ts, PowBits: curPoW}); err != nil {
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(12 * time.Second))
	var auth WireMsg
	if err := conn.ReadJSON(&auth); err != nil || auth.Type != "AUTH" {
		return
	}
	if auth.ProtoVersion != 0 && auth.ProtoVersion != ProtocolVersion {
		_ = conn.WriteJSON(WireMsg{Type: "ERROR", ProtoVersion: ProtocolVersion, Code: "ERR_PROTO_MISMATCH", Message: "unsupported proto_version"})
		return
	}
	// Canonicalise the key once: every map (clients, bans, admins, prop owners) is keyed
	// by the lowercase hex form, so mixed-case keys can't create a second identity.
	auth.PubKey = strings.ToLower(strings.TrimSpace(auth.PubKey))
	if !isValidHex64(auth.PubKey) {
		_ = conn.WriteJSON(WireMsg{Type: "ERROR", Code: "ERR_AUTH_FAILED", Message: "invalid Ed25519 pubkey"})
		return
	}
	reqHost := r.Host
	if h, _, splitErr := net.SplitHostPort(reqHost); splitErr == nil && h != "" {
		reqHost = h
	}
	if curPoW > 0 && !checkPoWTarget(nonce, auth.PubKey, auth.PowNonce, curPoW) {
		_ = conn.WriteJSON(WireMsg{Type: "ERROR", Code: "ERR_POW_FAILED", Message: "proof-of-work target not met"})
		return
	}
	if !verifyChallengeWithCandidates(auth.PubKey, nonce, ts, s.challengeDomains(reqHost, ip), auth.Signature) {
		_ = conn.WriteJSON(WireMsg{Type: "ERROR", Code: "ERR_AUTH_FAILED", Message: "invalid Ed25519 challenge signature"})
		return
	}

	pubLower := auth.PubKey
	hwLower := strings.ToLower(strings.TrimSpace(auth.HWID))
	if len(hwLower) > 128 {
		hwLower = hwLower[:128]
	}
	auth.AvatarHash = normalizeAvatarHash(auth.AvatarHash)
	avLower := auth.AvatarHash

	s.mu.RLock()
	banned := s.bannedKeys[pubLower] || s.bannedKeys[auth.PubKey] ||
		(s.federatedBans && s.fedBannedKeys[pubLower]) ||
		(ip != "" && s.bannedIPs[ip]) ||
		(isValidHex64(hwLower) && s.bannedHWIDs[hwLower])
	blockedAvatar := avLower != "" && avLower != "none" && (s.blockedItems[avLower] || s.blockedItems[auth.AvatarHash])
	isAdmin := s.adminKeys[pubLower]
	serverFull := s.maxPlayers > 0 && !isAdmin && s.clients[auth.PubKey] == nil && len(s.clients) >= s.maxPlayers
	s.mu.RUnlock()

	if serverFull {
		_ = conn.WriteJSON(WireMsg{Type: "ERROR", Code: "ERR_SERVER_FULL", Message: "server player cap reached"})
		return
	}

	// A bot started before the owner's first login must not take the first-start admin slot.
	isBot := strings.HasPrefix(strings.TrimSpace(auth.Nick), "[NPC]")
	for _, c := range auth.Capabilities {
		if strings.EqualFold(strings.TrimSpace(c), "npc") {
			isBot = true
		}
	}
	autoClaimedAdmin := false
	if !banned && !blockedAvatar && !isAdmin && !isBot && isValidHex64(pubLower) {
		s.mu.Lock()
		if !s.firstAdminClaimed && len(s.adminKeys) == 0 && len(s.cliAdmins) == 0 {
			s.firstAdminClaimed = true
			s.adminKeys[pubLower] = true
			isAdmin = true
			autoClaimedAdmin = true
			if err := s.persistFirstAdminLocked(pubLower); err != nil {
				log.Printf("Warning: could not persist first-start admin: %v", err)
			}
		}
		s.mu.Unlock()
	}

	if banned {
		_ = conn.WriteJSON(WireMsg{Type: "ERROR", Code: "ERR_BANNED", Message: "you are banned on this rektor87 server"})
		return
	}
	if blockedAvatar {
		_ = conn.WriteJSON(WireMsg{Type: "ERROR", Code: "ERR_BLOCKED_AVATAR", Message: "avatar hash is blocked"})
		return
	}
	cc.pubKey, cc.hwID, cc.ip = auth.PubKey, hwLower, ip
	cc.lastActiveNano.Store(time.Now().UnixNano())
	s.mu.Lock()
	if until, muted := s.mutedUntil[pubLower]; muted {
		if time.Now().Before(until) {
			cc.mutedUntilNano.Store(until.UnixNano()) // leaving and rejoining doesn't lift a mute
		} else {
			delete(s.mutedUntil, pubLower)
		}
	}
	s.mu.Unlock()
	cc.avatarHash = auth.AvatarHash
	cc.nick = sanitizeNick(auth.Nick, auth.PubKey)
	cc.capabilities = sanitizeCaps(auth.Capabilities)

	go cc.writePump()
	_ = conn.SetReadDeadline(time.Now().Add(PongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(PongWait))
		return nil
	})

	s.mu.Lock()
	if old, ok := s.clients[auth.PubKey]; ok && old != cc {
		old.close()
	}
	s.clients[auth.PubKey] = cc
	total := len(s.clients)
	existingProps := make([]WireMsg, 0, len(s.props))
	for _, pr := range s.props {
		existingProps = append(existingProps, pr)
	}
	existingPeers := make([]WireMsg, 0, len(s.clients))
	for pub, peer := range s.clients {
		if pub != auth.PubKey && peer.hasState {
			existingPeers = append(existingPeers, WireMsg{
				Type: "STATE", PubKey: peer.pubKey, Nick: peer.nick, AvatarHash: peer.avatarHash,
				AnimClip: peer.animClip, Scale: peer.avatarScale,
				Pos: []float32{peer.pos[0], peer.pos[1], peer.pos[2]}, Yaw: peer.yaw,
			})
		}
	}
	curSpawn := append([]float32(nil), s.worldSpawn...)
	curMOTD := s.worldMOTD
	curPortals := append([]WorldPortal(nil), s.worldPortals...)
	curRadioURL, curRadioTitle := s.radioURL, s.radioTitle
	s.mu.Unlock()

	s.mu.RLock()
	hActiveNow := s.effectiveHorrorActiveLocked(time.Now())
	s.mu.RUnlock()
	hVal := "false"
	if hActiveNow {
		hVal = "true"
	}
	s.mu.RLock()
	curPlacement := s.placementMode
	s.mu.RUnlock()
	cc.enqueueJSON(WireMsg{Type: "WELCOME", ProtoVersion: ProtocolVersion, PubKey: auth.PubKey, Nick: cc.nick, Channel: curPlacement}, false)
	cc.enqueueJSON(WireMsg{Type: "HORROR_UPDATE", Data: hVal}, false)
	if finiteVec3(curSpawn) {
		cc.enqueueJSON(WireMsg{Type: "SPAWN_UPDATE", Pos: curSpawn}, false)
	}
	if len(curPortals) > 0 {
		cc.enqueueJSON(WireMsg{Type: "PORTALS_UPDATE", Portals: curPortals}, false)
	}
	if curRadioURL != "" {
		cc.enqueueJSON(WireMsg{Type: "RADIO_UPDATE", Data: curRadioURL, Text: curRadioTitle}, false)
	}
	if curMOTD != "" {
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "MOTD", Channel: "whisper", Text: curMOTD, Timestamp: time.Now().Unix()}, false)
	}
	if isAdmin {
		txt := "Admin authenticated (/setspawn, /setenv, /setmotd, /setplacement, /horrormode, /addportal, /delportal, /clearportals, /setradio, /clearradio, /banfeed, /federatedbans, /blockhash, /unblockhash, /backupprops, /backups, /restoreprops, /maxplayers, /admins, /whois, /addadmin, /deladmin, /unban, /kick, /ban, /clearprops)"
		if autoClaimedAdmin {
			txt = "First-start admin claimed automatically and saved to world.toml! " + txt
		}
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: txt, Timestamp: time.Now().Unix()}, false)
		if s.host != nil && s.host.worldsDir != "" && s.isServerAdmin(pubLower) {
			s.whisper(cc, "World management: /worlds, /newworld <name> [owner], /delworld <name>, /giveworld <world> <player>, /takeworld <world> <player>")
		}
	}
	log.Printf("Player joined%s: %s (%s) [total: %d]", s.logTag(), cc.nick, auth.PubKey[:12], total)
	s.mu.RLock()
	annJ := s.announceJoins
	s.mu.RUnlock()
	if annJ {
		s.broadcast(auth.PubKey, WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: cc.nick + " joined the world.", Timestamp: time.Now().Unix()}, false)
	}

	for _, pr := range existingProps {
		cc.enqueueJSON(pr, false)
	}
	for _, st := range existingPeers {
		cc.enqueueJSON(st, false)
	}

	defer func() {
		s.mu.Lock()
		wasCurrent := false
		if cur, ok := s.clients[auth.PubKey]; ok && cur == cc {
			delete(s.clients, auth.PubKey)
			wasCurrent = true
		}
		var removed []string
		if wasCurrent && s.placementMode == "ephemeral" {
			for id, pr := range s.props {
				if pr.PubKey == auth.PubKey {
					delete(s.props, id)
					removed = append(removed, id)
				}
			}
		}
		s.mu.Unlock()
		if wasCurrent {
			s.broadcast(auth.PubKey, WireMsg{Type: "LEAVE", PubKey: auth.PubKey}, false)
			for _, id := range removed {
				s.broadcast(auth.PubKey, WireMsg{Type: "PROP_REMOVE", PropID: id}, false)
			}
		}
		log.Printf("Player left%s: %s (%s)", s.logTag(), cc.nick, auth.PubKey[:12])
		s.mu.RLock()
		annL := s.announceJoins
		s.mu.RUnlock()
		if annL {
			s.broadcast(auth.PubKey, WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "global", Text: cc.nick + " left the world.", Timestamp: time.Now().Unix()}, false)
		}
	}()

	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(PongWait))

		if msgType == websocket.BinaryMessage {
			nowVoice := time.Now()
			if nowVoice.Sub(cc.voiceWinStart) >= time.Second {
				cc.voiceWinStart, cc.voiceWinCount = nowVoice, 0
			}
			cc.voiceWinCount++
			if cc.voiceWinCount > MaxVoiceFramesPerSec || cc.muteLeft() > 0 {
				continue
			}
			if len(raw) > 1 && raw[0] == 0x02 && len(raw) <= MaxVoiceFrameBytes {
				if pubBytes, err := hex.DecodeString(auth.PubKey); err == nil && len(pubBytes) == 32 {
					pkt := make([]byte, 1+32+len(raw)-1)
					pkt[0] = 0x02
					copy(pkt[1:33], pubBytes)
					copy(pkt[33:], raw[1:])
					s.relayVoice(cc, pkt)
				}
			}
			continue
		}

		nowFrame := time.Now()
		cc.lastActiveNano.Store(nowFrame.UnixNano())
		if cc.msgWindowStart.IsZero() || nowFrame.Sub(cc.msgWindowStart) >= time.Second {
			cc.msgWindowStart = nowFrame
			cc.msgWindowCount = 1
		} else {
			cc.msgWindowCount++
			if cc.msgWindowCount > 60 {
				continue
			}
		}

		var msg WireMsg
		if json.Unmarshal(raw, &msg) != nil {
			s.sendError(cc, "ERR_BAD_JSON", "malformed JSON frame")
			continue
		}
		// Never trust client-supplied identity; relayed frames are rebuilt below from an
		// explicit field list so peers can't be used to fan out arbitrary payloads.
		msg.PubKey = auth.PubKey
		msg.TargetPub = strings.ToLower(strings.TrimSpace(msg.TargetPub))
		if msg.TargetPub != "" && !isValidHex64(msg.TargetPub) {
			continue
		}

		switch msg.Type {
		case "STATE":
			now := time.Now()
			if !cc.lastStateAt.IsZero() && now.Sub(cc.lastStateAt) < 12*time.Millisecond {
				continue
			}
			cc.lastStateAt = now
			if len(msg.Pos) > 0 && !finiteVec3(msg.Pos) {
				continue
			}
			out := WireMsg{
				Type: "STATE", PubKey: auth.PubKey,
				Yaw: sanitizeFiniteFloat(msg.Yaw), Pitch: sanitizeFiniteFloat(msg.Pitch), Roll: sanitizeFiniteFloat(msg.Roll),
				AnimClip: msg.AnimClip, Scale: msg.Scale,
				AvatarHash: normalizeAvatarHash(msg.AvatarHash),
			}
			if out.AnimClip < -1 || out.AnimClip > 64 {
				out.AnimClip = 0
			}
			if math.IsNaN(float64(out.Scale)) || math.IsInf(float64(out.Scale), 0) || out.Scale < 0.25 || out.Scale > 4.0 {
				out.Scale = 1.0
			}
			s.mu.Lock()
			if len(msg.Pos) == 3 {
				cc.pos = [3]float32{msg.Pos[0], msg.Pos[1], msg.Pos[2]}
				cc.hasState = true
				out.Pos = []float32{msg.Pos[0], msg.Pos[1], msg.Pos[2]}
			}
			cc.yaw = out.Yaw
			if msg.Nick != "" {
				cc.nick = sanitizeNick(msg.Nick, auth.PubKey)
			}
			if out.AvatarHash != "" {
				if out.AvatarHash != "none" && s.blockedItems[out.AvatarHash] {
					out.AvatarHash = "none"
				}
				cc.avatarHash = out.AvatarHash
			}
			cc.animClip = out.AnimClip
			cc.avatarScale = out.Scale
			out.Nick = cc.nick
			s.mu.Unlock()
			s.broadcast(auth.PubKey, out, true)

		case "REQ_ASSET":
			if !isValidHex64(msg.Hash) || s.isItemBlocked(msg.Hash) {
				continue
			}
			if !cc.lastReqAssetAt.IsZero() && time.Since(cc.lastReqAssetAt) < 120*time.Millisecond {
				continue
			}
			cc.lastReqAssetAt = time.Now()
			req := WireMsg{Type: "REQ_ASSET", PubKey: auth.PubKey, Hash: strings.ToLower(msg.Hash)}
			if msg.TargetPub != "" {
				s.mu.RLock()
				online := s.clients[msg.TargetPub] != nil
				s.mu.RUnlock()
				if online {
					req.TargetPub = msg.TargetPub
					s.sendTo(msg.TargetPub, req, false)
				} else if !s.streamCachedPropToPeer(cc, msg.Hash) {
					s.broadcast(auth.PubKey, req, false)
				}
			} else if !s.streamCachedPropToPeer(cc, msg.Hash) {
				s.broadcast(auth.PubKey, req, false)
			}

		case "ASSET_CHUNK":
			if !isValidHex64(msg.Hash) || len(msg.Data) > MaxAssetChunkChars || s.isItemBlocked(msg.Hash) {
				continue
			}
			if (msg.TargetPub == "" || strings.EqualFold(msg.TargetPub, auth.PubKey)) && s.handleCacheChunk(auth.PubKey, msg) {
				continue
			}
			if msg.Total <= 0 || msg.Total > 512 || msg.Seq < 0 || msg.Seq >= msg.Total {
				continue
			}
			chunk := WireMsg{
				Type: "ASSET_CHUNK", PubKey: auth.PubKey, TargetPub: msg.TargetPub, Hash: strings.ToLower(msg.Hash),
				Seq: msg.Seq, Total: msg.Total, Data: msg.Data,
			}
			if msg.TargetPub != "" {
				s.sendTo(msg.TargetPub, chunk, false)
			} else {
				s.broadcast(auth.PubKey, chunk, false)
			}

		case "PROP_SPAWN":
			mode := s.currentPlacement()
			if mode == "forbid" {
				s.sendError(cc, "ERR_PLACEMENT_FORBIDDEN", "prop placement is disabled")
				continue
			}
			if mode == "admin_only" || mode == "verified_only" {
				s.mu.RLock()
				canBuild := s.adminKeys[pubLower] || (mode == "verified_only" && s.builderKeys[pubLower])
				s.mu.RUnlock()
				if !canBuild && mode == "admin_only" {
					s.sendError(cc, "ERR_PLACEMENT_ADMIN_ONLY", "prop placement is restricted to admins")
					continue
				}
				if !canBuild {
					s.sendError(cc, "ERR_PLACEMENT_VERIFIED_ONLY", "prop placement requires builders.txt allowlist")
					continue
				}
			}
			if !isValidHex64(msg.Hash) || !isValidPropID(msg.PropID) || !finiteVec3(msg.Pos) {
				continue
			}
			if !cc.lastSpawnAt.IsZero() && time.Since(cc.lastSpawnAt) < 120*time.Millisecond {
				continue
			}
			cc.lastSpawnAt = time.Now()
			hLower := strings.ToLower(msg.Hash)
			// Store and relay only the fields a prop actually has. The raw frame can be
			// up to 512 KB and used to be persisted and re-sent to every joiner as-is.
			prop := WireMsg{
				Type: "PROP_SPAWN", PubKey: auth.PubKey, PropID: msg.PropID, Hash: hLower,
				Text: sanitizeControlChars(msg.Text, 80),
				Pos:  []float32{msg.Pos[0], msg.Pos[1], msg.Pos[2]},
				Yaw:  sanitizeFiniteFloat(msg.Yaw), Pitch: sanitizeFiniteFloat(msg.Pitch), Roll: sanitizeFiniteFloat(msg.Roll),
				Scale: msg.Scale, AnimClip: msg.AnimClip,
			}
			if math.IsNaN(float64(prop.Scale)) || math.IsInf(float64(prop.Scale), 0) || prop.Scale <= 0 {
				prop.Scale = 1.0
			} else if prop.Scale > 25.0 {
				prop.Scale = 25.0
			}
			if prop.AnimClip < -1 || prop.AnimClip > 64 {
				prop.AnimClip = 0
			}
			s.mu.Lock()
			if s.blockedItems[hLower] {
				s.mu.Unlock()
				s.sendError(cc, "ERR_BLOCKED_ITEM", "prop hash is blocked")
				continue
			}
			if ownerBytes, err := os.ReadFile(s.propCachePath(hLower) + ".owner"); err == nil {
				cachedOwner := strings.TrimSpace(string(ownerBytes))
				if cachedOwner != "" && !strings.EqualFold(cachedOwner, pubLower) && !s.adminKeys[pubLower] {
					s.mu.Unlock()
					s.sendError(cc, "ERR_DRM_PROTECTED", "asset is display-protected by owner")
					continue
				}
			}
			existing, isMove := s.props[prop.PropID]
			if isMove && !strings.EqualFold(existing.PubKey, auth.PubKey) {
				s.mu.Unlock()
				continue
			}
			owned := 0
			for _, pr := range s.props {
				if strings.EqualFold(pr.PubKey, auth.PubKey) && pr.PropID != prop.PropID {
					owned++
				}
			}
			// Moving a prop you already own must keep working when the world is full.
			limProps, limPerPlayer, _ := s.effectiveLimitsLocked()
			if owned >= limPerPlayer || (!isMove && len(s.props) >= limProps) {
				s.mu.Unlock()
				if owned >= limPerPlayer {
					s.sendError(cc, "ERR_PROP_LIMIT", fmt.Sprintf("you already own %d props here (limit %d)", owned, limPerPlayer))
				} else {
					s.sendError(cc, "ERR_PROP_LIMIT", fmt.Sprintf("this world is full (%d props)", limProps))
				}
				continue
			}
			s.props[prop.PropID] = prop
			s.savePersistentPropsLocked()
			propTotal := len(s.props)
			s.mu.Unlock()
			log.Printf("Prop spawned: id=%s by=%s hash=%s pos=[%.2f,%.2f,%.2f] (total=%d, mode=%s)", prop.PropID, cc.nick, hLower[:12], prop.Pos[0], prop.Pos[1], prop.Pos[2], propTotal, mode)
			s.appendAuditLog("PROP_SPAWN", cc.nick, auth.PubKey, fmt.Sprintf("id=%s hash=%s pos=[%.1f,%.1f,%.1f]", prop.PropID, hLower[:12], prop.Pos[0], prop.Pos[1], prop.Pos[2]))

			s.requestPropCacheFromClient(cc, auth.PubKey, hLower)
			s.broadcast(auth.PubKey, prop, false)

		case "PROP_ANIM":
			if msg.PropID == "" || msg.AnimClip < -1 || msg.AnimClip > 64 {
				continue
			}
			s.mu.Lock()
			if pr, ok := s.props[msg.PropID]; ok {
				pr.AnimClip = msg.AnimClip
				s.props[msg.PropID] = pr
				s.savePersistentPropsLocked()
				s.mu.Unlock()
				s.broadcast(auth.PubKey, WireMsg{Type: "PROP_ANIM", PubKey: auth.PubKey, PropID: msg.PropID, AnimClip: msg.AnimClip}, false)
			} else {
				s.mu.Unlock()
			}

		case "PROP_INTERACT":
			if msg.PropID == "" {
				continue
			}
			s.mu.RLock()
			_, exists := s.props[msg.PropID]
			s.mu.RUnlock()
			if exists {
				s.broadcast(auth.PubKey, WireMsg{Type: "PROP_INTERACT", PubKey: auth.PubKey, Nick: cc.nick, PropID: msg.PropID}, false)
			}

		case "PROP_TEXT":
			if msg.PropID == "" {
				continue
			}
			cleanLabel := sanitizeControlChars(msg.Text, 80)
			s.mu.Lock()
			if pr, ok := s.props[msg.PropID]; ok && (pr.PubKey == auth.PubKey || s.adminKeys[pubLower]) {
				pr.Text = cleanLabel
				s.props[msg.PropID] = pr
				s.savePersistentPropsLocked()
				s.mu.Unlock()
				s.broadcast("", WireMsg{Type: "PROP_TEXT", PubKey: auth.PubKey, PropID: msg.PropID, Text: cleanLabel}, false)
			} else {
				s.mu.Unlock()
			}

		case "PROP_REMOVE":
			if msg.PropID == "" {
				continue
			}
			s.mu.Lock()
			pr, ok := s.props[msg.PropID]
			allow := ok && (pr.PubKey == auth.PubKey || s.adminKeys[pubLower])
			if allow {
				delete(s.props, msg.PropID)
				s.savePersistentPropsLocked()
				s.gcUnusedCachedPropsLocked()
			}
			s.mu.Unlock()
			if allow {
				s.appendAuditLog("PROP_REMOVE", cc.nick, auth.PubKey, "id="+msg.PropID)
				s.broadcast("", WireMsg{Type: "PROP_REMOVE", PubKey: auth.PubKey, PropID: msg.PropID}, false)
			}

		case "CHAT":
			now := time.Now()
			if !cc.lastChatAt.IsZero() && now.Sub(cc.lastChatAt) < 250*time.Millisecond {
				continue
			}
			cc.lastChatAt = now
			txt := strings.TrimSpace(msg.Text)
			maxChatLen := 512
			if msg.Channel == "whisper" && strings.HasPrefix(txt, "R87XFER:") {
				maxChatLen = 2048
			}
			if txt == "" || len(txt) > maxChatLen {
				continue
			}
			// Strip control characters (newlines, escapes) so chat can't forge extra
			// lines in other players' chat boxes or in the server log.
			if txt = sanitizeControlChars(txt, 0); txt == "" {
				continue
			}
			// Muted players can still file a report and finish item transfers, nothing else.
			if left := cc.muteLeft(); left > 0 && !strings.HasPrefix(txt, "/report ") && !strings.HasPrefix(txt, "R87XFER:") {
				if time.Since(cc.lastMuteNote) > 10*time.Second {
					cc.lastMuteNote = time.Now()
					s.whisper(cc, fmt.Sprintf("You are muted for another %d min.", int(left.Minutes())+1))
				}
				continue
			}
			if txt == "/clearmyprops" {
				s.handleClearMyProps(cc)
				continue
			}
			if strings.HasPrefix(txt, "/giveprop ") {
				fields := strings.Fields(strings.TrimPrefix(txt, "/giveprop "))
				if len(fields) >= 2 {
					pidQ := strings.ToLower(fields[0])
					recQ := strings.ToLower(fields[1])
					s.mu.Lock()
					targetPub, targetNick := "", ""
					for pub, peer := range s.clients {
						if strings.EqualFold(peer.nick, recQ) || strings.HasPrefix(strings.ToLower(pub), recQ) {
							targetPub, targetNick = peer.pubKey, peer.nick
							break
						}
					}
					var updatedProp *WireMsg
					if targetPub != "" {
						for id, pr := range s.props {
							if strings.HasPrefix(strings.ToLower(id), pidQ) && (strings.EqualFold(pr.PubKey, cc.pubKey) || s.adminKeys[pubLower]) {
								pr.PubKey = targetPub
								s.props[id] = pr
								cp := pr
								updatedProp = &cp
								s.savePersistentPropsLocked()
								break
							}
						}
					}
					s.mu.Unlock()
					if updatedProp != nil {
						s.broadcast("", *updatedProp, false)
						cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Transferred prop %s ownership to %s.", updatedProp.PropID[:minInt(6, len(updatedProp.PropID))], targetNick), Timestamp: time.Now().Unix()}, false)
					} else {
						cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Usage: /giveprop <prop_id_prefix> <online_nick|pubkey>", Timestamp: time.Now().Unix()}, false)
					}
				}
				continue
			}
			if txt == "/propstats" {
				s.mu.RLock()
				counts := make(map[string]int)
				for _, pr := range s.props {
					k := pr.PubKey
					if len(k) > 8 {
						k = k[:8]
					}
					if peer, ok := s.clients[pr.PubKey]; ok && peer.nick != "" {
						k = peer.nick
					}
					counts[k]++
				}
				var parts []string
				for k, c := range counts {
					parts = append(parts, fmt.Sprintf("%s=%d", k, c))
				}
				totP := len(s.props)
				s.mu.RUnlock()
				summary := "(none)"
				if len(parts) > 0 {
					summary = strings.Join(parts, ", ")
				}
				cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper",
					Text:      fmt.Sprintf("Prop Breakdown (%d/%d): %s", totP, s.maxPropsOrDefault(), summary),
					Timestamp: time.Now().Unix()}, false)
				continue
			}
			if txt == "/worldstats" {
				s.mu.RLock()
				pCnt := len(s.props)
				cCnt := len(s.clients)
				pm := s.placementMode
				up := int64(time.Since(s.startedAt).Seconds())
				diskMB := float64(s.propCacheDiskUsage()) / (1024.0 * 1024.0)
				s.mu.RUnlock()
				cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper",
					Text:      fmt.Sprintf("World Stats: peers=%d | props=%d | mode=%s | cache=%.2f MB | uptime=%ds", cCnt, pCnt, pm, diskMB, up),
					Timestamp: time.Now().Unix()}, false)
				continue
			}
			if txt == "/whois" || strings.HasPrefix(txt, "/whois ") || txt == "/playerinfo" || strings.HasPrefix(txt, "/playerinfo ") {
				s.handleAdminWhois(cc, txt)
				continue
			}
			if txt == "/worlds" {
				s.whisper(cc, s.worldsSummary())
				continue
			}
			if isModerationCommand(txt) {
				s.handleModerationCommand(cc, txt)
				continue
			}
			// Moderators (who aren't admins) get /kick; admins keep the full version below.
			if strings.HasPrefix(txt, "/kick ") {
				s.mu.RLock()
				modOnly := s.modKeys[pubLower] && !s.adminKeys[pubLower]
				s.mu.RUnlock()
				if modOnly {
					s.handleModerationCommand(cc, txt)
					continue
				}
			}
			if isHostCommand(txt) {
				s.handleHostCommand(cc, txt)
				continue
			}
			if txt == "/setspawn" || strings.HasPrefix(txt, "/setspawn ") ||
				strings.HasPrefix(txt, "/setenv ") || txt == "/setenv" ||
				txt == "/horrormode" || strings.HasPrefix(txt, "/horrormode ") ||
				strings.HasPrefix(txt, "/addportal ") || txt == "/addportal" ||
				strings.HasPrefix(txt, "/delportal ") || txt == "/delportal" ||
				txt == "/clearportals" ||
				strings.HasPrefix(txt, "/setradio ") || txt == "/setradio" ||
				txt == "/clearradio" ||
				strings.HasPrefix(txt, "/banfeed ") || txt == "/banfeed" || txt == "/banfeeds" ||
				strings.HasPrefix(txt, "/federatedbans ") || txt == "/federatedbans" ||
				strings.HasPrefix(txt, "/unban ") || txt == "/unban" ||
				strings.HasPrefix(txt, "/addadmin ") || txt == "/addadmin" ||
				strings.HasPrefix(txt, "/deladmin ") || txt == "/deladmin" ||
				strings.HasPrefix(txt, "/addbuilder ") || strings.HasPrefix(txt, "/delbuilder ") || txt == "/builders" ||
				txt == "/powbits" || strings.HasPrefix(txt, "/powbits ") ||
				txt == "/maxplayers" || strings.HasPrefix(txt, "/maxplayers ") ||
				txt == "/setmotd" || strings.HasPrefix(txt, "/setmotd ") ||
				txt == "/setplacement" || strings.HasPrefix(txt, "/setplacement ") ||
				txt == "/reload" || txt == "/admins" || txt == "/bans" || txt == "/blockedhashes" ||
				txt == "/backups" || txt == "/restoreprops" || strings.HasPrefix(txt, "/restoreprops ") ||
				strings.HasPrefix(txt, "/kick ") || strings.HasPrefix(txt, "/ban ") || txt == "/clearprops" || txt == "/backupprops" ||
				strings.HasPrefix(txt, "/blockhash ") || strings.HasPrefix(txt, "/unblockhash ") {
				s.handleAdminCommand(cc, txt)
				continue
			}
			chat := WireMsg{Type: "CHAT", PubKey: auth.PubKey, Nick: cc.nick, Text: txt, Timestamp: now.Unix()}
			switch {
			case msg.Channel == "proximity":
				chat.Channel = "proximity"
				s.broadcastProximity(cc, chat, 35.0)
			case msg.Channel == "whisper":
				// A whisper with no recipient used to fall through to global chat.
				if msg.TargetPub == "" {
					continue
				}
				chat.Channel, chat.TargetPub = "whisper", msg.TargetPub
				s.sendTo(msg.TargetPub, chat, false)
			default:
				chat.Channel = "global"
				s.broadcast(auth.PubKey, chat, false)
			}
		}
	}
}

func (s *Rektor87Server) handleClearMyProps(cc *ClientConn) {
	s.mu.Lock()
	var ids []string
	for id, pr := range s.props {
		if strings.EqualFold(pr.PubKey, cc.pubKey) {
			ids = append(ids, id)
			delete(s.props, id)
		}
	}
	if len(ids) > 0 {
		s.savePersistentPropsLocked()
		s.gcUnusedCachedPropsLocked()
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.broadcast("", WireMsg{Type: "PROP_REMOVE", PropID: id}, false)
	}
	cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Cleared %d of your props.", len(ids)), Timestamp: time.Now().Unix()}, false)
}

func (s *Rektor87Server) handleAdminCommand(cc *ClientConn, cmd string) {
	pubLower := strings.ToLower(cc.pubKey)
	s.mu.RLock()
	isAdmin := s.adminKeys[pubLower]
	s.mu.RUnlock()
	if !isAdmin {
		s.sendError(cc, "ERR_FORBIDDEN", "admin privileges required")
		return
	}
	log.Printf("[ADMIN AUDIT] by=%s (%s): %s", cc.nick, pubLower[:12], sanitizeControlChars(cmd, 180))
	s.appendAuditLog("ADMIN_CMD", cc.nick, cc.pubKey, cmd)
	switch {
	case cmd == "/setenv" || strings.HasPrefix(cmd, "/setenv "):
		envArg := strings.TrimSpace(strings.TrimPrefix(cmd, "/setenv"))
		if envArg == "" {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Usage: /setenv <file.glb> (must exist in server world folder)", Timestamp: time.Now().Unix()}, false)
			return
		}
		s.mu.Lock()
		err := s.updateWorldEnvLocked(envArg)
		s.mu.Unlock()
		if err != nil {
			s.sendError(cc, "ERR_SETENV", err.Error())
			return
		}
		s.broadcast("", WireMsg{Type: "WORLD_RELOAD", Data: envArg}, false)
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Environment updated to " + envArg + " — reloading clients.", Timestamp: time.Now().Unix()}, false)
	case cmd == "/setspawn" || strings.HasPrefix(cmd, "/setspawn "):
		var newPos []float32
		if cmd == "/setspawn" {
			s.mu.RLock()
			if !cc.hasState {
				s.mu.RUnlock()
				return
			}
			newPos = []float32{cc.pos[0], cc.pos[1], cc.pos[2]}
			s.mu.RUnlock()
		} else {
			var x, y, z float32
			if _, err := fmt.Sscanf(strings.TrimPrefix(cmd, "/setspawn "), "%f %f %f", &x, &y, &z); err != nil {
				return
			}
			newPos = []float32{x, y, z}
		}
		s.mu.Lock()
		err := s.updateWorldSpawnLocked(newPos)
		s.mu.Unlock()
		if err == nil {
			s.broadcast("", WireMsg{Type: "SPAWN_UPDATE", Pos: newPos}, false)
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Spawn updated to [%.2f, %.2f, %.2f].", newPos[0], newPos[1], newPos[2]), Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/addportal" || strings.HasPrefix(cmd, "/addportal "):
		fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(cmd, "/addportal")))
		if len(fields) == 0 {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Usage: /addportal <host:port|url|world name> [portal name]", Timestamp: time.Now().Unix()}, false)
			return
		}
		pURL, pName := fields[0], ""
		if len(fields) > 1 {
			pName = strings.Join(fields[1:], " ")
		}
		// "/addportal arena" (or "main") links to another world hosted by this server.
		for _, sib := range s.siblingWorlds() {
			if strings.EqualFold(fields[0], sib.worldName) || (sib.worldName == "" && strings.EqualFold(fields[0], "main")) {
				pURL = strings.TrimSuffix(strings.TrimPrefix(sib.worldURL, "http://"), "/world.toml")
				if pName == "" {
					pName = sib.statusSnapshot().Title
				}
				break
			}
		}
		if pName == "" {
			pName = pURL
		}
		s.mu.Lock()
		if !cc.hasState {
			s.mu.Unlock()
			return
		}
		floorY := cc.pos[1] - 1.65
		if math.Abs(float64(floorY)) < 0.25 {
			floorY = 0
		}
		updated := append(append([]WorldPortal(nil), s.worldPortals...), WorldPortal{
			Name: sanitizeControlChars(pName, 40), URL: pURL, Pos: []float32{cc.pos[0], floorY, cc.pos[2]}, Radius: 1.75,
		})
		err := s.updateWorldPortalsLocked(updated)
		s.mu.Unlock()
		if err == nil {
			s.broadcast("", WireMsg{Type: "PORTALS_UPDATE", Portals: updated}, false)
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Added portal " + pName, Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/delportal" || strings.HasPrefix(cmd, "/delportal "):
		q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/delportal")))
		s.mu.Lock()
		var kept []WorldPortal
		for _, p := range s.worldPortals {
			if !strings.Contains(strings.ToLower(p.Name), q) && !strings.Contains(strings.ToLower(p.URL), q) {
				kept = append(kept, p)
			}
		}
		_ = s.updateWorldPortalsLocked(kept)
		s.mu.Unlock()
		s.broadcast("", WireMsg{Type: "PORTALS_UPDATE", Portals: kept}, false)
	case cmd == "/clearportals":
		s.mu.Lock()
		_ = s.updateWorldPortalsLocked(nil)
		s.mu.Unlock()
		s.broadcast("", WireMsg{Type: "PORTALS_UPDATE", Portals: nil}, false)
	case cmd == "/setradio" || strings.HasPrefix(cmd, "/setradio ") || cmd == "/clearradio":
		streamURL, title := "", ""
		if cmd != "/clearradio" {
			fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(cmd, "/setradio")))
			if len(fields) > 0 && !strings.EqualFold(fields[0], "off") {
				if !strings.HasPrefix(fields[0], "http://") && !strings.HasPrefix(fields[0], "https://") {
					s.sendError(cc, "ERR_SETRADIO", "stream URL must start with http:// or https://")
					return
				}
				streamURL = fields[0]
				if len(fields) > 1 {
					title = sanitizeControlChars(strings.Join(fields[1:], " "), 48)
				}
			}
		}
		s.mu.Lock()
		_ = s.updateWorldAudioLocked(streamURL, title)
		s.mu.Unlock()
		s.broadcast("", WireMsg{Type: "RADIO_UPDATE", Data: streamURL, Text: title}, false)
	case strings.HasPrefix(cmd, "/blockhash "):
		hArg := strings.TrimSpace(strings.TrimPrefix(cmd, "/blockhash "))
		s.mu.Lock()
		ok := s.addBlockedHashLocked(hArg)
		s.mu.Unlock()
		if !ok {
			s.sendError(cc, "ERR_BAD_HASH", "expected 64-char hex SHA-256 hash")
		} else {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Blocked asset checksum: " + strings.ToLower(hArg), Timestamp: time.Now().Unix()}, false)
		}
	case strings.HasPrefix(cmd, "/unblockhash "):
		hArg := strings.TrimSpace(strings.TrimPrefix(cmd, "/unblockhash "))
		s.mu.Lock()
		n := s.removeBlockedHashLocked(hArg)
		s.mu.Unlock()
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Removed %d block entry/entries for %s", n, strings.ToLower(hArg)), Timestamp: time.Now().Unix()}, false)
	case cmd == "/setmotd" || strings.HasPrefix(cmd, "/setmotd "):
		rawMotd := strings.TrimSpace(strings.TrimPrefix(cmd, "/setmotd"))
		if rawMotd == "" {
			s.mu.RLock()
			cur := s.worldMOTD
			s.mu.RUnlock()
			if cur == "" {
				cur = "(none)"
			}
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Current MOTD: " + cur + " (use /setmotd <text> or /setmotd clear)", Timestamp: time.Now().Unix()}, false)
			return
		}
		if strings.EqualFold(rawMotd, "clear") || strings.EqualFold(rawMotd, "off") {
			rawMotd = ""
		}
		cleanMotd := sanitizeControlChars(rawMotd, 240)
		s.mu.Lock()
		err := s.updateWorldMOTDLocked(cleanMotd)
		s.mu.Unlock()
		if err != nil {
			s.sendError(cc, "ERR_MOTD", err.Error())
		} else if cleanMotd == "" {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Cleared world MOTD in world.toml.", Timestamp: time.Now().Unix()}, false)
		} else {
			s.broadcast("", WireMsg{Type: "CHAT", Nick: "MOTD", Channel: "global", Text: cleanMotd, Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/backups":
		bList, err := s.listPropBackups()
		if err != nil || len(bList) == 0 {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "No backups found in backups/. Run /backupprops first.", Timestamp: time.Now().Unix()}, false)
		} else {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Backups (%d): %s", len(bList), strings.Join(bList, ", ")), Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/backupprops":
		s.mu.Lock()
		fname, err := s.backupPersistentPropsLocked()
		s.mu.Unlock()
		if err != nil {
			s.sendError(cc, "ERR_BACKUP", err.Error())
		} else {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Saved prop backup: backups/" + fname, Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/restoreprops" || strings.HasPrefix(cmd, "/restoreprops "):
		arg := strings.TrimSpace(strings.TrimPrefix(cmd, "/restoreprops"))
		if arg == "" || strings.EqualFold(arg, "list") {
			bList, err := s.listPropBackups()
			if err != nil || len(bList) == 0 {
				cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "No backups found in backups/. Run /backupprops first.", Timestamp: time.Now().Unix()}, false)
			} else {
				cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Backups: " + strings.Join(bList, ", ") + " (use /restoreprops <file>)", Timestamp: time.Now().Unix()}, false)
			}
			return
		}
		s.mu.Lock()
		oldIDs, restored, err := s.restorePersistentPropsLocked(arg)
		s.mu.Unlock()
		if err != nil {
			s.sendError(cc, "ERR_RESTORE", err.Error())
			return
		}
		for _, id := range oldIDs {
			s.broadcast("", WireMsg{Type: "PROP_REMOVE", PropID: id}, false)
		}
		for _, pr := range restored {
			s.broadcast("", pr, false)
		}
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Rollback complete from backups/%s (%d previous -> %d restored props).", filepath.Base(arg), len(oldIDs), len(restored)), Timestamp: time.Now().Unix()}, false)
	case cmd == "/bans":
		s.mu.RLock()
		kCnt, ipCnt, hwCnt, fedCnt := len(s.bannedKeys), len(s.bannedIPs), len(s.bannedHWIDs), len(s.fedBannedKeys)
		s.mu.RUnlock()
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Active bans: keys=%d, ips=%d, hwids=%d, federated=%d", kCnt, ipCnt, hwCnt, fedCnt), Timestamp: time.Now().Unix()}, false)
	case cmd == "/blockedhashes":
		s.mu.RLock()
		var sample []string
		for h := range s.blockedItems {
			if len(h) == 64 && len(sample) < 6 {
				sample = append(sample, h[:12]+"...")
			}
		}
		tot := len(s.blockedItems)
		s.mu.RUnlock()
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Blocked hashes (%d): %s", tot, strings.Join(sample, ", ")), Timestamp: time.Now().Unix()}, false)
	case cmd == "/reload":
		s.reloadConfigFiles(true)
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Reloaded world.toml, bans.txt, builders.txt, and blocked_items.txt.", Timestamp: time.Now().Unix()}, false)
	case cmd == "/admins":
		s.mu.RLock()
		var keys []string
		for k := range s.adminKeys {
			keys = append(keys, k)
		}
		s.mu.RUnlock()
		if len(keys) == 0 {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "No admin keys configured.", Timestamp: time.Now().Unix()}, false)
		} else {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Admins (%d): %s", len(keys), strings.Join(keys, ", ")), Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/setplacement" || strings.HasPrefix(cmd, "/setplacement "):
		pmArg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/setplacement")))
		if !isValidPlacementMode(pmArg) {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Usage: /setplacement <forbid|ephemeral|admin_only|verified_only|persistent>", Timestamp: time.Now().Unix()}, false)
			return
		}
		s.mu.Lock()
		err := s.updateWorldPlacementLocked(pmArg)
		s.mu.Unlock()
		if err != nil {
			s.sendError(cc, "ERR_PLACEMENT", err.Error())
		} else {
			s.broadcast("", WireMsg{Type: "WELCOME", ProtoVersion: ProtocolVersion, Channel: pmArg}, false)
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Updated placement_mode = " + pmArg, Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/powbits" || strings.HasPrefix(cmd, "/powbits "):
		arg := strings.TrimSpace(strings.TrimPrefix(cmd, "/powbits"))
		if arg == "" {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Current PoW difficulty: %d bits (0..24). Usage: /powbits <n>", s.powBits.Load()), Timestamp: time.Now().Unix()}, false)
			return
		}
		var nb int
		if _, err := fmt.Sscanf(arg, "%d", &nb); err != nil || nb < 0 || nb > 24 {
			s.sendError(cc, "ERR_POWBITS", "expected integer 0..24")
			return
		}
		s.powBits.Store(int32(nb))
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Updated PoW difficulty to %d bits.", nb), Timestamp: time.Now().Unix()}, false)
	case cmd == "/maxplayers" || strings.HasPrefix(cmd, "/maxplayers "):
		arg := strings.TrimSpace(strings.TrimPrefix(cmd, "/maxplayers"))
		if arg == "" {
			s.mu.RLock()
			curMax, curOnline := s.maxPlayers, len(s.clients)
			s.mu.RUnlock()
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Players: %d online | max_players=%d (0 = unlimited). Usage: /maxplayers <n>", curOnline, curMax), Timestamp: time.Now().Unix()}, false)
			return
		}
		var nMax int
		if _, err := fmt.Sscanf(arg, "%d", &nMax); err != nil || nMax < 0 {
			s.sendError(cc, "ERR_MAXPLAYERS", "expected non-negative integer")
			return
		}
		s.mu.Lock()
		err := s.updateWorldMaxPlayersLocked(nMax)
		s.mu.Unlock()
		if err != nil {
			s.sendError(cc, "ERR_MAXPLAYERS", err.Error())
		} else {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Updated max_players = %d in world.toml.", nMax), Timestamp: time.Now().Unix()}, false)
		}
	case cmd == "/horrormode" || strings.HasPrefix(cmd, "/horrormode "):
		arg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/horrormode")))
		s.mu.Lock()
		var nextArmed bool
		switch arg {
		case "on", "true", "1", "enable":
			nextArmed = true
		case "off", "false", "0", "disable":
			nextArmed = false
		default:
			nextArmed = !s.horrorMode
		}
		err := s.updateWorldHorrorModeLocked(nextArmed)
		nowActive := s.effectiveHorrorActiveLocked(time.Now())
		s.lastHorrorBroadcast = nowActive
		s.mu.Unlock()
		if err != nil {
			s.sendError(cc, "ERR_HORROR_MODE", err.Error())
			return
		}
		hVal := "false"
		if nowActive {
			hVal = "true"
		}
		s.broadcast("", WireMsg{Type: "HORROR_UPDATE", Data: hVal}, false)
		statusTxt := fmt.Sprintf("Horror mode scheduled=%v (active window 00:00-03:00; currently_active=%v)", nextArmed, nowActive)
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: statusTxt, Timestamp: time.Now().Unix()}, false)
	case cmd == "/clearprops":
		s.mu.Lock()
		ids := make([]string, 0, len(s.props))
		for id := range s.props {
			ids = append(ids, id)
		}
		s.props = make(map[string]WireMsg)
		s.savePersistentPropsLocked()
		s.gcUnusedCachedPropsLocked()
		s.mu.Unlock()
		for _, id := range ids {
			s.broadcast("", WireMsg{Type: "PROP_REMOVE", PropID: id}, false)
		}
	case cmd == "/builders":
		s.mu.RLock()
		bCnt := len(s.builderKeys)
		var bSample []string
		for bk := range s.builderKeys {
			if len(bSample) < 8 && len(bk) >= 8 {
				bSample = append(bSample, bk[:8])
			}
		}
		s.mu.RUnlock()
		extra := ""
		if len(bSample) > 0 {
			extra = " [" + strings.Join(bSample, ", ") + "]"
		}
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Verified builders allowlisted: %d (builders.txt)%s", bCnt, extra), Timestamp: time.Now().Unix()}, false)
	case strings.HasPrefix(cmd, "/addbuilder "):
		q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/addbuilder ")))
		s.mu.Lock()
		targetPub := ""
		if isValidHex64(q) {
			targetPub = q
		} else {
			for pub, peer := range s.clients {
				if strings.EqualFold(peer.nick, q) || strings.HasPrefix(strings.ToLower(pub), q) {
					targetPub = strings.ToLower(pub)
					break
				}
			}
		}
		if isValidHex64(targetPub) && !s.builderKeys[targetPub] {
			s.builderKeys[targetPub] = true
			bp := filepath.Join(s.worldDir, "builders.txt")
			if f, err := os.OpenFile(bp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
				_, _ = fmt.Fprintf(f, "%s # added at %s\n", targetPub, time.Now().UTC().Format(time.RFC3339))
				_ = f.Close()
				s.buildersModTime = fileModTime(bp)
			}
		}
		s.mu.Unlock()
		if isValidHex64(targetPub) {
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Added builder: " + targetPub[:12] + "...", Timestamp: time.Now().Unix()}, false)
		}
	case strings.HasPrefix(cmd, "/delbuilder "):
		q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/delbuilder ")))
		s.mu.Lock()
		delete(s.builderKeys, q)
		bp := filepath.Join(s.worldDir, "builders.txt")
		n := removeTokenFromFlatFile(bp, q)
		if n > 0 {
			s.buildersModTime = fileModTime(bp)
		}
		s.mu.Unlock()
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Removed %d builder entry/entries.", n), Timestamp: time.Now().Unix()}, false)
	case strings.HasPrefix(cmd, "/addadmin "):
		q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/addadmin ")))
		s.mu.Lock()
		targetPub := ""
		if isValidHex64(q) {
			targetPub = q
		} else {
			for pub, peer := range s.clients {
				if strings.EqualFold(peer.nick, q) || strings.HasPrefix(strings.ToLower(pub), q) {
					targetPub = strings.ToLower(pub)
					break
				}
			}
		}
		var addErr error
		if isValidHex64(targetPub) {
			addErr = s.addAdminKeyLocked(targetPub)
		}
		s.mu.Unlock()
		switch {
		case targetPub == "":
			s.whisper(cc, "No player matches that. Usage: /addadmin <nick|pubkey>")
		case addErr != nil:
			s.whisper(cc, "Could not save the admin: "+addErr.Error())
		default:
			s.whisper(cc, "Added admin "+targetPub[:12]+" for this world.")
		}
	case cmd == "/deladmin" || strings.HasPrefix(cmd, "/deladmin "):
		q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/deladmin")))
		if q == "" {
			s.whisper(cc, "Usage: /deladmin <nick|pubkey>  (see /admins)")
			return
		}
		s.mu.Lock()
		targetPub := s.resolvePlayerKeyLocked(q)
		var delErr error
		if targetPub != "" {
			delErr = s.removeAdminKeyLocked(targetPub)
		}
		s.mu.Unlock()
		switch {
		case targetPub == "":
			s.whisper(cc, "No admin matches that. Usage: /deladmin <nick|pubkey>")
		case delErr != nil:
			s.whisper(cc, delErr.Error())
		default:
			s.whisper(cc, "Removed admin "+targetPub[:12]+" from this world.")
		}
	case cmd == "/federatedbans" || strings.HasPrefix(cmd, "/federatedbans "):
		arg := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(cmd, "/federatedbans")))
		s.mu.Lock()
		switch arg {
		case "on", "true", "1", "enable":
			s.federatedBans = true
			_ = s.updateWorldBanFeedsLocked()
		case "off", "false", "0", "disable":
			s.federatedBans = false
			_ = s.updateWorldBanFeedsLocked()
		}
		curFed := s.federatedBans
		feedCnt := len(s.banFeeds)
		s.mu.Unlock()
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Federated bans: %v (%d feed(s)). Usage: /federatedbans <on|off>", curFed, feedCnt), Timestamp: time.Now().Unix()}, false)
		if curFed && feedCnt > 0 {
			go s.syncFederatedBanFeeds(true)
		}
	case cmd == "/banfeed" || cmd == "/banfeeds" || strings.HasPrefix(cmd, "/banfeed "):
		fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(cmd, "/banfeeds"), "/banfeed")))
		s.mu.Lock()
		if len(fields) == 0 || strings.EqualFold(fields[0], "list") {
			feedsCopy := append([]string(nil), s.banFeeds...)
			s.mu.Unlock()
			if len(feedsCopy) == 0 {
				cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "No ban feeds configured. Usage: /banfeed <add|del|list> [http(s)://url]", Timestamp: time.Now().Unix()}, false)
			} else {
				cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Ban feeds: " + strings.Join(feedsCopy, ", "), Timestamp: time.Now().Unix()}, false)
			}
			return
		}
		sub := strings.ToLower(fields[0])
		feedURL := ""
		if len(fields) > 1 {
			feedURL = strings.TrimSpace(fields[1])
		} else if strings.HasPrefix(fields[0], "http://") || strings.HasPrefix(fields[0], "https://") {
			sub = "add"
			feedURL = strings.TrimSpace(fields[0])
		}
		switch sub {
		case "add":
			if !strings.HasPrefix(feedURL, "http://") && !strings.HasPrefix(feedURL, "https://") {
				s.mu.Unlock()
				cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Invalid feed URL (expected http:// or https://)", Timestamp: time.Now().Unix()}, false)
				return
			}
			exists := false
			for _, u := range s.banFeeds {
				if strings.EqualFold(u, feedURL) {
					exists = true
					break
				}
			}
			if !exists {
				s.banFeeds = append(s.banFeeds, feedURL)
				_ = s.updateWorldBanFeedsLocked()
			}
			s.mu.Unlock()
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Added federated ban feed: " + feedURL, Timestamp: time.Now().Unix()}, false)
			go s.syncFederatedBanFeeds(true)
		case "del", "rm", "remove":
			var kept []string
			removed := 0
			for _, u := range s.banFeeds {
				if strings.EqualFold(u, feedURL) || (feedURL != "" && strings.Contains(strings.ToLower(u), strings.ToLower(feedURL))) {
					removed++
				} else {
					kept = append(kept, u)
				}
			}
			s.banFeeds = kept
			_ = s.updateWorldBanFeedsLocked()
			s.mu.Unlock()
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Removed %d ban feed(s).", removed), Timestamp: time.Now().Unix()}, false)
			go s.syncFederatedBanFeeds(true)
		default:
			s.mu.Unlock()
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Usage: /banfeed <add|del|list> [http(s)://url]", Timestamp: time.Now().Unix()}, false)
		}
	case strings.HasPrefix(cmd, "/unban "):
		tok := strings.TrimSpace(strings.TrimPrefix(cmd, "/unban "))
		s.mu.Lock()
		n := s.removeBanTokenLocked(tok)
		s.mu.Unlock()
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: fmt.Sprintf("Removed %d ban entry/entries for %s", n, tok), Timestamp: time.Now().Unix()}, false)
	case strings.HasPrefix(cmd, "/kick ") || strings.HasPrefix(cmd, "/ban "):
		isBan := strings.HasPrefix(cmd, "/ban ")
		q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(cmd, "/ban "), "/kick ")))
		s.mu.Lock()
		var target *ClientConn
		for pub, peer := range s.clients {
			if pub != cc.pubKey && (strings.HasPrefix(strings.ToLower(pub), q) || strings.EqualFold(peer.nick, q)) {
				target = peer
				break
			}
		}
		if isBan && target != nil {
			s.appendBanKeyLocked(target.pubKey)
			if target.ip != "" {
				s.appendBanIPLocked(target.ip)
			}
			if isValidHex64(target.hwID) {
				s.appendBanHWIDLocked(target.hwID)
			}
		} else if isBan && isValidHex64(q) {
			s.appendBanKeyLocked(q)
		}
		s.mu.Unlock()
		if target != nil {
			code, act := "ERR_KICKED", "kicked"
			if isBan {
				code, act = "ERR_BANNED", "banned"
			}
			s.sendError(target, code, "you were "+act+" by a world admin")
			go func(t *ClientConn) { time.Sleep(50 * time.Millisecond); t.close() }(target)
		}
	}
}

func (s *Rektor87Server) handleAdminWhois(cc *ClientConn, cmd string) {
	pubLower := strings.ToLower(cc.pubKey)
	s.mu.RLock()
	isAdmin := s.adminKeys[pubLower]
	s.mu.RUnlock()
	if !isAdmin {
		return
	}
	q := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(cmd, "/whois"), "/playerinfo")))
	if q == "" {
		cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: "Usage: /whois <nick|pubkey prefix>", Timestamp: time.Now().Unix()}, false)
		return
	}
	s.mu.RLock()
	for pub, peer := range s.clients {
		if strings.HasPrefix(strings.ToLower(pub), q) || strings.EqualFold(peer.nick, q) {
			info := fmt.Sprintf("Player %s | pubkey=%s | ip=%s | hwid=%s | pos=[%.1f, %.1f, %.1f]",
				peer.nick, peer.pubKey, peer.ip, peer.hwID, peer.pos[0], peer.pos[1], peer.pos[2])
			s.mu.RUnlock()
			cc.enqueueJSON(WireMsg{Type: "CHAT", Nick: "REKTOR87", Channel: "whisper", Text: info, Timestamp: time.Now().Unix()}, false)
			return
		}
	}
	s.mu.RUnlock()
}

func sanitizeControlChars(raw string, maxLen int) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(raw) {
		if r < 32 || r == 127 {
			continue
		}
		b.WriteRune(r)
		count++
		if maxLen > 0 && count >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitizeNick(raw, pub string) string {
	n := sanitizeControlChars(raw, 24)
	if n == "" {
		if len(pub) >= 8 {
			return pub[:8]
		}
		return "anon"
	}
	return n
}

func sanitizeCaps(caps []string) []string {
	if len(caps) > 16 {
		caps = caps[:16]
	}
	var out []string
	for _, c := range caps {
		c = strings.TrimSpace(c)
		if c != "" && len(c) <= 32 {
			out = append(out, c)
		}
	}
	return out
}

func (s *Rektor87Server) relayVoice(sender *ClientConn, packet []byte) {
	s.mu.RLock()
	sPos := sender.pos
	var targets []*ClientConn
	for pub, c := range s.clients {
		if pub == sender.pubKey {
			continue
		}
		dx, dy, dz := float64(c.pos[0]-sPos[0]), float64(c.pos[1]-sPos[1]), float64(c.pos[2]-sPos[2])
		if math.Sqrt(dx*dx+dy*dy+dz*dz) <= 35.0 {
			targets = append(targets, c)
		}
	}
	s.mu.RUnlock()
	for _, t := range targets {
		t.enqueueRaw(websocket.BinaryMessage, packet, true)
	}
}

func (s *Rektor87Server) broadcastProximity(sender *ClientConn, msg WireMsg, radius float64) {
	s.mu.RLock()
	sPos := sender.pos
	var targets []*ClientConn
	for pub, c := range s.clients {
		if pub == sender.pubKey {
			continue
		}
		dx, dy, dz := float64(c.pos[0]-sPos[0]), float64(c.pos[1]-sPos[1]), float64(c.pos[2]-sPos[2])
		if math.Sqrt(dx*dx+dy*dy+dz*dz) <= radius {
			targets = append(targets, c)
		}
	}
	s.mu.RUnlock()
	if len(targets) == 0 {
		return
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	for _, t := range targets {
		t.enqueueRaw(websocket.TextMessage, b, false)
	}
}

func (s *Rektor87Server) isItemBlocked(hash string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.blockedItems[strings.ToLower(hash)] || s.blockedItems[hash]
}

func (s *Rektor87Server) broadcast(senderPub string, msg WireMsg, dropOK bool) {
	s.mu.RLock()
	peers := make([]*ClientConn, 0, len(s.clients))
	for pub, c := range s.clients {
		if pub != senderPub {
			peers = append(peers, c)
		}
	}
	s.mu.RUnlock()
	if len(peers) == 0 {
		return
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return
	}
	for _, p := range peers {
		p.enqueueRaw(websocket.TextMessage, b, dropOK)
	}
}

func (s *Rektor87Server) sendTo(targetPub string, msg WireMsg, dropOK bool) {
	s.mu.RLock()
	target := s.clients[targetPub]
	s.mu.RUnlock()
	if target != nil {
		target.enqueueJSON(msg, dropOK)
	}
}

func loadFlatSet(path string) map[string]bool {
	set := make(map[string]bool)
	f, err := os.Open(path)
	if err != nil {
		return set
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		set[strings.ToLower(fields[0])] = true
	}
	return set
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
