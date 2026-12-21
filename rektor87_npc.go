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
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

const (
	NPCProtoVersion    = 1
	NPCMaxReadBytes    = 512 * 1024
	NPCMaxAvatarBytes  = 24 * 1024 * 1024
	NPCAssetChunkBytes = 64 * 1024
)

type NPCWireMsg struct {
	Type         string    `json:"type"`
	ProtoVersion int       `json:"proto_version,omitempty"`
	Capabilities []string  `json:"capabilities,omitempty"`
	Nonce        string    `json:"nonce,omitempty"`
	PowBits      int       `json:"pow_bits,omitempty"`
	PowNonce     uint64    `json:"pow_nonce,omitempty"`
	Timestamp    int64     `json:"timestamp,omitempty"`
	PubKey       string    `json:"pubkey,omitempty"`
	HWID         string    `json:"hwid,omitempty"`
	TargetPub    string    `json:"target_pub,omitempty"`
	Signature    string    `json:"signature,omitempty"`
	AvatarHash   string    `json:"avatar_hash,omitempty"`
	PropHash     string    `json:"prop_hash,omitempty"`
	ItemName     string    `json:"item_name,omitempty"`
	ItemType     string    `json:"item_type,omitempty"`
	TradeID      string    `json:"trade_id,omitempty"`
	Nick         string    `json:"nick,omitempty"`
	Pos          []float32 `json:"pos,omitempty"`
	Yaw          float32   `json:"yaw,omitempty"`
	Pitch        float32   `json:"pitch,omitempty"`
	Roll         float32   `json:"roll,omitempty"`
	Hash         string    `json:"hash,omitempty"`
	Seq          int       `json:"seq,omitempty"`
	Total        int       `json:"total,omitempty"`
	Data         string    `json:"data,omitempty"`
	Text         string    `json:"text,omitempty"`
	Channel      string    `json:"channel,omitempty"`
	Scale        float32   `json:"scale,omitempty"`
	AnimClip     int       `json:"anim_clip,omitempty"`
	Code         string    `json:"code,omitempty"`
	Message      string    `json:"message,omitempty"`
}

// AgentAction is read as one JSON object per line from stdin (e.g. from llama.cpp bridge).
// Supported action types:
//
//	{"type":"say","text":"...","channel":"global|proximity"}
//	{"type":"whisper","target":"<nick|pubkey>","text":"..."}
//	{"type":"move_to","x":0,"y":2,"z":5}
//	{"type":"move_rel","dx":1,"dy":0,"dz":-1}
//	{"type":"look_at","x":0,"y":2,"z":0}
//	{"type":"follow","target":"<nick|pubkey>"}
//	{"type":"set_mode","mode":"stationary|wander"}
//	{"type":"set_home","x":0,"y":2,"z":8,"radius":6}
//	{"type":"set_avatar","path":"/path/to/avatar.glb"}
//	{"type":"set_anim","clip":0}
type NPCAssetLicense struct {
	AssetHash    string `json:"asset_hash"`
	CreatorPub   string `json:"creator_pub"`
	OwnerPub     string `json:"owner_pub"`
	Transferable bool   `json:"transferable"`
	IssuedAt     int64  `json:"issued_at"`
	Signature    string `json:"signature"`
}

type NPCTransferWhisperPayload struct {
	Action     string           `json:"action"`
	TransferID string           `json:"transfer_id"`
	AssetKind  string           `json:"asset_kind"`
	FileName   string           `json:"file_name"`
	Hash       string           `json:"hash"`
	License    *NPCAssetLicense `json:"license,omitempty"`
}

const npcTransferWhisperPrefix = "R87XFER:"

func (b *NPCBot) sendTransferWhisper(targetPub string, payload NPCTransferWhisperPayload) {
	if strings.TrimSpace(targetPub) == "" {
		return
	}
	if rawB, err := json.Marshal(payload); err == nil {
		_ = b.sendJSON(NPCWireMsg{
			Type:      "CHAT",
			Channel:   "whisper",
			TargetPub: strings.ToLower(strings.TrimSpace(targetPub)),
			Text:      npcTransferWhisperPrefix + string(rawB),
		})
	}
}

type AgentAction struct {
	Type    string  `json:"type"`
	Text    string  `json:"text,omitempty"`
	Channel string  `json:"channel,omitempty"`
	Target  string  `json:"target,omitempty"`
	Mode    string  `json:"mode,omitempty"`
	Path    string  `json:"path,omitempty"`
	Name    string  `json:"name,omitempty"`
	X       float32 `json:"x,omitempty"`
	Y       float32 `json:"y,omitempty"`
	Z       float32 `json:"z,omitempty"`
	DX      float32 `json:"dx,omitempty"`
	DY      float32 `json:"dy,omitempty"`
	DZ      float32 `json:"dz,omitempty"`
	Radius  float32 `json:"radius,omitempty"`
	Clip    int     `json:"clip,omitempty"`
}

type NPCKeypair struct {
	PubKey  ed25519.PublicKey
	PrivKey ed25519.PrivateKey
	pubHex  string
}

func loadOrCreateNPCKeypair(dir string) (*NPCKeypair, error) {
	_ = os.MkdirAll(dir, 0700)
	keyPath := filepath.Join(dir, "identity.key")
	if b, err := os.ReadFile(keyPath); err == nil {
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err == nil && len(raw) == ed25519.SeedSize {
			priv := ed25519.NewKeyFromSeed(raw)
			pub := priv.Public().(ed25519.PublicKey)
			return &NPCKeypair{PubKey: pub, PrivKey: priv, pubHex: hex.EncodeToString(pub)}, nil
		}
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(seed)+"\n"), 0600)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &NPCKeypair{PubKey: pub, PrivKey: priv, pubHex: hex.EncodeToString(pub)}, nil
}

func (kp *NPCKeypair) signChallenge(nonce string, ts int64, domain string) string {
	msg := fmt.Sprintf("rektor87:%s:%d:%s", nonce, ts, strings.ToLower(strings.TrimSpace(domain)))
	return base64.StdEncoding.EncodeToString(ed25519.Sign(kp.PrivKey, []byte(msg)))
}

func (kp *NPCKeypair) PubHex() string {
	return kp.pubHex
}

func (kp *NPCKeypair) signTransfer(assetHash, targetPub string) string {
	msg := fmt.Sprintf("rektor87-transfer:%s:%s", strings.ToLower(strings.TrimSpace(assetHash)), strings.ToLower(strings.TrimSpace(targetPub)))
	return base64.StdEncoding.EncodeToString(ed25519.Sign(kp.PrivKey, []byte(msg)))
}

func solveNPCPoW(nonce, pubHex string, bits int) uint64 {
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

func loadAndValidateGLB(path string) (string, []byte, error) {
	b, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return "", nil, err
	}
	if len(b) < 20 || len(b) > NPCMaxAvatarBytes {
		return "", nil, fmt.Errorf("invalid GLB size (%d bytes)", len(b))
	}
	if binary.LittleEndian.Uint32(b[0:4]) != 0x46546C67 {
		return "", nil, fmt.Errorf("invalid GLB magic header")
	}
	jsonLen := int(binary.LittleEndian.Uint32(b[12:16]))
	chunkType := binary.LittleEndian.Uint32(b[16:20])
	if chunkType != 0x4E4F534A || jsonLen <= 0 || 20+jsonLen > len(b) {
		return "", nil, fmt.Errorf("corrupt glTF JSON chunk")
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), b, nil
}

type PeerInfo struct {
	PubKey   string    `json:"pubkey"`
	Nick     string    `json:"nick"`
	Pos      []float32 `json:"pos"`
	Yaw      float32   `json:"yaw"`
	LastSeen time.Time `json:"-"`
}

type NPCPropConfig struct {
	Name          string  `json:"name"`
	Path          string  `json:"path"`
	Scale         float64 `json:"scale,omitempty"`
	CooldownSec   int     `json:"cooldown_sec,omitempty"`
	OncePerPlayer bool    `json:"once_per_player,omitempty"`
	MaxStock      int     `json:"max_stock,omitempty"`
}

type LoadedProp struct {
	Name          string
	Hash          string
	Data          []byte
	Scale         float32
	Cooldown      time.Duration
	OncePerPlayer bool
	MaxStock      int
	GivenTotal    int
}

type NPCBot struct {
	mu                sync.Mutex
	conn              *websocket.Conn
	writeMu           sync.Mutex
	configPath        string
	baseCfg           NPCConfig
	nick              string
	persona           string
	ownerPubKey       string
	mode              string // "stationary", "wander", "fly", or "player"
	homePos           [3]float32
	wanderRadius      float32
	flyHeight         float32
	nextWanderAt      time.Time
	desiredYaw        float32
	lookSweepAt       time.Time
	followPub         string
	nightGlitch       bool
	nightGlitchChat   bool
	nightGlitchForce  bool
	nightGlitchLoc    *time.Location
	glitchBurstActive bool
	glitchBurstUntil  time.Time
	nextGlitchBurstAt time.Time
	nextGlitchChatAt  time.Time
	glitchAnchor      [3]float32
	avatarHash        string
	avatarBytes       []byte
	avatarScale       float32
	pos               [3]float32
	targetPos         [3]float32
	hasTarget         bool
	yaw               float32
	animClip          int
	peers             map[string]PeerInfo
	propsByName       map[string]LoadedProp
	assetsByHash      map[string][]byte
	kp                *NPCKeypair
	waypoints         [][3]float32
	waypointLines     []string
	waypointIdx       int
	waypointDwell     time.Duration
	pendingWPLine     string
	propReactLines    []string
	lastPropReactAt   time.Time
	lastLeaveChatAt   time.Time
	maxPropsPerPlayer int
	peerGiveCount     map[string]int
	proximityGreeting string
	greetedPeers      map[string]time.Time
	loreLines         []string
	idleLines         []string
	idleInterval      time.Duration
	nextIdleChatAt    time.Time
	loreIdx           int
	lingerSince       map[string]time.Time
	lastLingerLineAt  time.Time
	keywordTriggers   map[string]AgentAction
	memoryPath        string
	schedule          []NPCScheduleSlot
	activeSchedIdx    int
	llmCooldown       time.Duration
	lastPeerLLMAt     map[string]time.Time
	lastEmoteWaveAt   map[string]time.Time
	chatHistory       map[string][]LlamaChatMessage
	lastNPCReplyAt    time.Time
	npcExchangeCount  int
	propLastGive      map[string]map[string]time.Time
	pendingTrades     map[string]LoadedProp
	streamSem         chan struct{}
	outEventsCh       chan map[string]any
}

func (b *NPCBot) emitEvent(ev map[string]any) {
	select {
	case b.outEventsCh <- ev:
	default:
	}
}

func (b *NPCBot) sendJSON(v any) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return fmt.Errorf("not connected")
	}
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := c.WriteJSON(v); err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

func (b *NPCBot) setAvatarFile(glbPath string) error {
	h, data, err := loadAndValidateGLB(glbPath)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.avatarHash = h
	b.avatarBytes = data
	b.mu.Unlock()
	log.Printf("Loaded avatar GLB: %s (sha256=%s, %d bytes)", glbPath, h[:12], len(data))
	return nil
}

func sanitizeF32(v float32, fallback float32) float32 {
	f := float64(v)
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > 100000 {
		return fallback
	}
	return v
}

func lerpAngleDegNPC(a, b, t float32) float32 {
	diff := float32(math.Mod(float64(b-a+540.0), 360.0) - 180.0)
	return a + diff*t
}

func normalizeNPCMode(raw string) (string, bool) {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case "stationary", "wander", "fly", "player":
		return m, true
	case "sim", "simulated":
		return "player", true
	default:
		return "", false
	}
}

func (b *NPCBot) isNightGlitchWindowLocked(now time.Time) bool {
	if b.nightGlitchForce {
		return true
	}
	if !b.nightGlitch {
		return false
	}
	loc := b.nightGlitchLoc
	if loc == nil {
		loc = time.Local
	}
	h := now.In(loc).Hour()
	return h >= 1 && h < 3
}

func (b *NPCBot) clearNightGlitchBurstLocked() {
	if b.glitchBurstActive {
		b.pos = b.glitchAnchor
		if (b.mode == "stationary" || b.mode == "wander") && b.pos[1] < b.homePos[1] {
			b.pos[1] = b.homePos[1]
		}
		b.glitchBurstActive = false
		b.animClip = 0
	}
}

func (b *NPCBot) registerPropCatalog(items []NPCPropConfig, propsDir string) {
	byName := make(map[string]LoadedProp)
	byHash := make(map[string][]byte)

	// 1. Auto-load all .glb files from props_dir if configured
	dirClean := strings.TrimSpace(propsDir)
	if dirClean != "" {
		entries, err := os.ReadDir(dirClean)
		if err != nil {
			log.Printf("props_dir %q unreadable: %v", dirClean, err)
		} else {
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".glb") {
					continue
				}
				fullPath := filepath.Join(dirClean, ent.Name())
				baseName := strings.TrimSuffix(ent.Name(), filepath.Ext(ent.Name()))
				name := strings.ToLower(strings.TrimSpace(baseName))
				if name == "" {
					continue
				}
				h, data, err := loadAndValidateGLB(fullPath)
				if err != nil {
					log.Printf("prop %q skipped (%s): %v", name, fullPath, err)
					continue
				}
				byName[name] = LoadedProp{
					Name:     name,
					Hash:     h,
					Data:     data,
					Scale:    1.0,
					Cooldown: 10 * time.Second,
				}
				byHash[h] = data
				log.Printf("Loaded prop from dir %q: %s (sha256=%s, %d bytes)", name, fullPath, h[:12], len(data))
			}
		}
	}

	// 2. Explicit props list overrides/augments directory entries with custom scale/cooldowns
	for _, it := range items {
		name := strings.ToLower(strings.TrimSpace(it.Name))
		if name == "" || strings.TrimSpace(it.Path) == "" {
			continue
		}
		h, data, err := loadAndValidateGLB(it.Path)
		if err != nil {
			log.Printf("prop %q skipped (%s): %v", name, it.Path, err)
			continue
		}
		cd := time.Duration(it.CooldownSec) * time.Second
		if cd <= 0 {
			cd = 10 * time.Second
		}
		byName[name] = LoadedProp{
			Name:          name,
			Hash:          h,
			Data:          data,
			Scale:         clampNPCScale(it.Scale),
			Cooldown:      cd,
			OncePerPlayer: it.OncePerPlayer,
			MaxStock:      it.MaxStock,
		}
		byHash[h] = data
		log.Printf("Loaded prop %q: %s (sha256=%s, %d bytes)", name, it.Path, h[:12], len(data))
	}
	b.mu.Lock()
	b.propsByName = byName
	b.assetsByHash = byHash
	b.mu.Unlock()
}

func (b *NPCBot) streamAssetChunks(targetPub, reqHash string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("streamAssetChunks panic recovered: %v", r)
		}
	}()
	if b.streamSem != nil {
		b.streamSem <- struct{}{}
		defer func() { <-b.streamSem }()
	}
	b.mu.Lock()
	var data []byte
	if strings.EqualFold(b.avatarHash, reqHash) {
		data = b.avatarBytes
	} else if d, ok := b.assetsByHash[strings.ToLower(strings.TrimSpace(reqHash))]; ok {
		data = d
	}
	b.mu.Unlock()
	if len(data) == 0 {
		return
	}
	total := (len(data) + NPCAssetChunkBytes - 1) / NPCAssetChunkBytes
	for i := 0; i < total; i++ {
		end := i*NPCAssetChunkBytes + NPCAssetChunkBytes
		if end > len(data) {
			end = len(data)
		}
		if err := b.sendJSON(NPCWireMsg{
			Type:      "ASSET_CHUNK",
			TargetPub: targetPub,
			Hash:      strings.ToLower(strings.TrimSpace(reqHash)),
			Seq:       i,
			Total:     total,
			Data:      base64.StdEncoding.EncodeToString(data[i*NPCAssetChunkBytes : end]),
		}); err != nil {
			return
		}
		if (i+1)%4 == 0 {
			time.Sleep(2 * time.Millisecond)
		}
	}
}
func (b *NPCBot) replyChat(channel, targetPub, text string) {
	if strings.EqualFold(strings.TrimSpace(channel), "whisper") && strings.TrimSpace(targetPub) != "" {
		_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: targetPub, Text: text})
		return
	}
	_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: text})
}

func (b *NPCBot) givePropToPlayer(propName, requesterPub, requesterNick, replyChannel string) {
	key := strings.ToLower(strings.TrimSpace(propName))
	reqPub := strings.ToLower(strings.TrimSpace(requesterPub))
	if key == "" || reqPub == "" || reqPub == "broadcast" {
		return
	}
	now := time.Now()
	b.mu.Lock()
	pr, ok := b.propsByName[key]
	if !ok {
		b.mu.Unlock()
		b.replyChat(replyChannel, reqPub, fmt.Sprintf("Unknown prop %q.", propName))
		return
	}
	if pr.MaxStock > 0 && pr.GivenTotal >= pr.MaxStock {
		b.mu.Unlock()
		b.replyChat(replyChannel, reqPub, fmt.Sprintf("Sorry %s, %s is out of stock.", requesterNick, pr.Name))
		return
	}
	if b.maxPropsPerPlayer > 0 && b.peerGiveCount[reqPub] >= b.maxPropsPerPlayer {
		capLim := b.maxPropsPerPlayer
		b.mu.Unlock()
		b.replyChat(replyChannel, reqPub, fmt.Sprintf("%s reached the limit of %d prop(s) per player.", requesterNick, capLim))
		return
	}
	if b.propLastGive[key] == nil {
		b.propLastGive[key] = make(map[string]time.Time)
	}
	if prev, seen := b.propLastGive[key][reqPub]; seen {
		if pr.OncePerPlayer {
			b.mu.Unlock()
			b.replyChat(replyChannel, reqPub, fmt.Sprintf("%s already received %s.", requesterNick, pr.Name))
			return
		}
		if now.Sub(prev) < pr.Cooldown {
			rem := int((pr.Cooldown - now.Sub(prev)).Seconds()) + 1
			b.mu.Unlock()
			b.replyChat(replyChannel, reqPub, fmt.Sprintf("Wait %ds before requesting %s again.", rem, pr.Name))
			return
		}
	}
	b.propLastGive[key][reqPub] = now
	b.peerGiveCount[reqPub]++
	pr.GivenTotal++
	b.propsByName[key] = pr
	b.pendingTrades[reqPub] = pr
	var sig string
	if b.kp != nil {
		sig = b.kp.signTransfer(pr.Hash, reqPub)
	}
	b.mu.Unlock()

	tradeID := fmt.Sprintf("npc_%d", now.UnixNano())
	// Initiate trade session with the requesting player and place the prop on offer
	_ = b.sendJSON(NPCWireMsg{
		Type:      "TRADE_REQ",
		TargetPub: reqPub,
		TradeID:   tradeID,
		Hash:      pr.Hash,
		PropHash:  pr.Hash,
		ItemName:  pr.Name,
		ItemType:  "prop",
		Nick:      pr.Name,
		Scale:     pr.Scale,
		Signature: sig,
	})
	_ = b.sendJSON(NPCWireMsg{
		Type:      "TRADE_OFFER",
		TargetPub: reqPub,
		TradeID:   tradeID,
		Hash:      pr.Hash,
		PropHash:  pr.Hash,
		ItemName:  pr.Name,
		ItemType:  "prop",
		Nick:      pr.Name,
		Scale:     pr.Scale,
		Signature: sig,
	})
	b.sendTransferWhisper(reqPub, NPCTransferWhisperPayload{
		Action:     "OFFER",
		TransferID: tradeID,
		AssetKind:  "prop",
		FileName:   pr.Name + ".glb",
		Hash:       pr.Hash,
		License:    nil,
	})
	b.replyChat(replyChannel, reqPub, fmt.Sprintf("Started trade with %s for %q - accept the trade window to receive it.", requesterNick, pr.Name))
}

func (b *NPCBot) handleChatCommand(senderPub, senderNick, channel, text string) bool {
	clean := strings.TrimSpace(text)
	if clean == "" {
		return false
	}
	low := strings.ToLower(clean)

	// 1. Owner location & behavior controls (matched by owner_pubkey)
	b.mu.Lock()
	owner := strings.TrimSpace(b.ownerPubKey)
	var ownerPos []float32
	senderLow := strings.ToLower(strings.TrimSpace(senderPub))
	if owner != "" && strings.EqualFold(senderLow, owner) {
		if p, ok := b.peers[senderLow]; ok && len(p.Pos) == 3 {
			ownerPos = []float32{p.Pos[0], p.Pos[1], p.Pos[2]}
		}
	}
	b.mu.Unlock()

	if owner != "" && strings.EqualFold(senderPub, owner) {
		switch {
		case low == "come" || low == "here":
			b.mu.Lock()
			b.followPub = senderLow
			if len(ownerPos) == 3 {
				b.targetPos = [3]float32{ownerPos[0], ownerPos[1], ownerPos[2]}
				b.hasTarget = true
			}
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "On my way."})
			return true
		case low == "follow" || low == "follow me":
			b.mu.Lock()
			b.followPub = senderLow
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Following you."})
			return true
		case low == "stay" || low == "stop":
			b.mu.Lock()
			b.mode = "stationary"
			b.followPub = ""
			b.homePos = b.pos
			b.hasTarget = false
			b.animClip = 0
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Holding position here."})
			return true
		case low == "wander" || low == "roam":
			b.mu.Lock()
			b.mode = "wander"
			b.followPub = ""
			b.homePos = [3]float32{b.pos[0], b.homePos[1], b.pos[2]}
			b.targetPos = b.homePos
			b.hasTarget = math.Abs(float64(b.pos[1]-b.homePos[1])) > 0.05
			b.nextWanderAt = time.Now()
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Wandering around this spot."})
			return true
		case low == "fly" || low == "hover":
			b.mu.Lock()
			b.mode = "fly"
			b.followPub = ""
			b.homePos = [3]float32{b.pos[0], b.homePos[1], b.pos[2]}
			b.nextWanderAt = time.Now()
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Taking flight around this area."})
			return true
		case low == "player" || low == "sim":
			b.mu.Lock()
			b.mode = "player"
			b.followPub = ""
			b.homePos = [3]float32{b.pos[0], b.homePos[1], b.pos[2]}
			b.nextWanderAt = time.Now()
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Switching to free-roam player behavior."})
			return true
		case low == "glitch on" || low == "nightglitch on":
			b.mu.Lock()
			b.nightGlitch = true
			b.nightGlitchForce = false
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: senderPub, Text: "Night glitch armed (active 01:00-03:00)."})
			return true
		case low == "glitch off" || low == "nightglitch off" || low == "glitch stop":
			b.mu.Lock()
			b.nightGlitch = false
			b.nightGlitchForce = false
			b.clearNightGlitchBurstLocked()
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: senderPub, Text: "Night glitch disarmed and cleared."})
			return true
		case low == "glitch now" || low == "glitch test":
			b.mu.Lock()
			b.nightGlitchForce = true
			b.nextGlitchBurstAt = time.Now()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: senderPub, Text: "Forcing possession glitch preview (say 'glitch off' to stop)."})
			return true
		case low == "glitch chat on" || low == "nightglitch chat on":
			b.mu.Lock()
			b.nightGlitchChat = true
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: senderPub, Text: "Night glitch chat enabled."})
			return true
		case low == "glitch chat off" || low == "nightglitch chat off":
			b.mu.Lock()
			b.nightGlitchChat = false
			b.persistConfigLocked()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: senderPub, Text: "Night glitch chat disabled (visual movement glitch only)."})
			return true
		case low == "reload props":
			b.registerPropCatalog(b.baseCfg.Props, b.baseCfg.PropsDir)
			b.mu.Lock()
			cntP := len(b.propsByName)
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: senderPub, Text: fmt.Sprintf("Reloaded prop catalog (%d prop(s) ready).", cntP)})
			return true
		case low == "glitch status":
			b.mu.Lock()
			armed := b.nightGlitch
			chatOn := b.nightGlitchChat
			forced := b.nightGlitchForce
			active := b.isNightGlitchWindowLocked(time.Now())
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: senderPub, Text: fmt.Sprintf("Night glitch status: armed=%v, chat=%v, forced=%v, active_now=%v (window 01:00-03:00).", armed, chatOn, forced, active)})
			return true
		case strings.HasPrefix(low, "go "):
			parts := strings.Fields(low[3:])
			if len(parts) == 3 || len(parts) == 2 {
				var nx, ny, nz float64
				var ok bool
				if len(parts) == 3 {
					_, err1 := fmt.Sscanf(parts[0], "%f", &nx)
					_, err2 := fmt.Sscanf(parts[1], "%f", &ny)
					_, err3 := fmt.Sscanf(parts[2], "%f", &nz)
					ok = (err1 == nil && err2 == nil && err3 == nil)
				} else {
					_, err1 := fmt.Sscanf(parts[0], "%f", &nx)
					_, err2 := fmt.Sscanf(parts[1], "%f", &nz)
					b.mu.Lock()
					ny = float64(b.pos[1])
					b.mu.Unlock()
					ok = (err1 == nil && err2 == nil)
				}
				if ok {
					x32 := sanitizeF32(float32(nx), 0)
					y32 := sanitizeF32(float32(ny), 1.65)
					z32 := sanitizeF32(float32(nz), 0)
					b.mu.Lock()
					b.mode = "stationary"
					b.followPub = ""
					b.homePos = [3]float32{x32, y32, z32}
					b.targetPos = [3]float32{x32, y32, z32}
					b.hasTarget = true
					b.persistConfigLocked()
					b.mu.Unlock()
					_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: fmt.Sprintf("Heading to (%.1f, %.1f, %.1f).", x32, y32, z32)})
					return true
				}
			}
		}
	}

	// 2. Prop request commands (`list props`, `props`, `give <name>`, `request <name>`, `prop <name>`)
	if low == "props" || low == "list props" {
		b.mu.Lock()
		var names []string
		for k := range b.propsByName {
			names = append(names, k)
		}
		b.mu.Unlock()
		if len(names) == 0 {
			b.replyChat(channel, senderPub, "No props in stock right now.")
		} else {
			b.replyChat(channel, senderPub, "Available props: "+strings.Join(names, ", ")+" (say: give <name>)")
		}
		return true
	}
	for _, prefix := range []string{"give ", "request ", "prop "} {
		if strings.HasPrefix(low, prefix) {
			reqName := strings.TrimSpace(clean[len(prefix):])
			if reqName != "" {
				b.givePropToPlayer(reqName, senderPub, senderNick, channel)
				return true
			}
		}
	}
	b.mu.Lock()
	var matchedAct *AgentAction
	for kw, act := range b.keywordTriggers {
		kClean := strings.ToLower(strings.TrimSpace(kw))
		if kClean != "" && strings.Contains(low, kClean) {
			cp := act
			matchedAct = &cp
			break
		}
	}
	b.mu.Unlock()
	if matchedAct != nil {
		b.applyAction(*matchedAct)
		return true
	}
	return false
}

func (b *NPCBot) findPeerPub(query string) string {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for pub, p := range b.peers {
		if strings.EqualFold(pub, q) || strings.HasPrefix(strings.ToLower(pub), q) || strings.EqualFold(p.Nick, q) {
			return pub
		}
	}
	return ""
}

func (b *NPCBot) nearbyPeersLocked(maxDist float32) []map[string]any {
	var near []map[string]any
	for _, p := range b.peers {
		if len(p.Pos) != 3 {
			continue
		}
		dx := p.Pos[0] - b.pos[0]
		dy := p.Pos[1] - b.pos[1]
		dz := p.Pos[2] - b.pos[2]
		d := float32(math.Sqrt(float64(dx*dx + dy*dy + dz*dz)))
		if d <= maxDist {
			near = append(near, map[string]any{
				"nick":   p.Nick,
				"pubkey": p.PubKey,
				"dist":   math.Round(float64(d)*10) / 10,
				"pos":    p.Pos,
			})
		}
	}
	return near
}

func (b *NPCBot) applyAction(act AgentAction) {
	switch strings.ToLower(strings.TrimSpace(act.Type)) {
	case "say":
		txt := strings.TrimSpace(act.Text)
		if txt == "" {
			return
		}
		ch := strings.ToLower(strings.TrimSpace(act.Channel))
		if ch != "proximity" {
			ch = "global"
		}
		_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: ch, Text: txt})
	case "whisper":
		txt := strings.TrimSpace(act.Text)
		pub := b.findPeerPub(act.Target)
		if txt != "" && pub != "" {
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "whisper", TargetPub: pub, Text: txt})
		}
	case "give_prop":
		pub := b.findPeerPub(act.Target)
		nick := act.Target
		if pub == "" {
			pub = "broadcast"
		}
		if strings.TrimSpace(nick) == "" {
			nick = "traveler"
		}
		b.givePropToPlayer(act.Name, pub, nick, "proximity")
	case "move_to":
		b.mu.Lock()
		b.followPub = ""
		b.targetPos = [3]float32{sanitizeF32(act.X, b.pos[0]), sanitizeF32(act.Y, b.pos[1]), sanitizeF32(act.Z, b.pos[2])}
		b.hasTarget = true
		b.mu.Unlock()
	case "move_rel":
		b.mu.Lock()
		b.followPub = ""
		b.targetPos = [3]float32{
			sanitizeF32(b.pos[0]+act.DX, b.pos[0]),
			sanitizeF32(b.pos[1]+act.DY, b.pos[1]),
			sanitizeF32(b.pos[2]+act.DZ, b.pos[2]),
		}
		b.hasTarget = true
		b.mu.Unlock()
	case "follow":
		pub := b.findPeerPub(act.Target)
		b.mu.Lock()
		b.followPub = pub
		if pub == "" {
			b.hasTarget = false
		}
		b.mu.Unlock()
	case "status":
		b.mu.Lock()
		st := map[string]any{
			"event":        "status",
			"nick":         b.nick,
			"pubkey":       b.kp.PubHex(),
			"mode":         b.mode,
			"pos":          []float32{b.pos[0], b.pos[1], b.pos[2]},
			"home":         []float32{b.homePos[0], b.homePos[1], b.homePos[2]},
			"night_glitch": b.isNightGlitchWindowLocked(time.Now()),
			"peers":        len(b.peers),
		}
		b.mu.Unlock()
		b.emitEvent(st)
	case "set_persona":
		if pTxt := strings.TrimSpace(act.Text); pTxt != "" {
			b.mu.Lock()
			b.persona = pTxt
			b.baseCfg.Persona = pTxt
			b.persistConfigLocked()
			b.mu.Unlock()
		}
	case "set_mode":
		if m, ok := normalizeNPCMode(act.Mode); ok {
			b.mu.Lock()
			b.mode = m
			b.followPub = ""
			if m == "stationary" {
				b.targetPos = b.homePos
				b.hasTarget = true
			} else {
				b.nextWanderAt = time.Now()
			}
			b.persistConfigLocked()
			b.mu.Unlock()
		}
	case "set_home":
		b.mu.Lock()
		b.homePos = [3]float32{sanitizeF32(act.X, b.homePos[0]), sanitizeF32(act.Y, b.homePos[1]), sanitizeF32(act.Z, b.homePos[2])}
		if act.Radius > 0 {
			b.wanderRadius = sanitizeF32(act.Radius, b.wanderRadius)
		}
		if b.mode == "stationary" {
			b.targetPos = b.homePos
			b.hasTarget = true
		}
		b.persistConfigLocked()
		b.mu.Unlock()
	case "set_avatar":
		p := strings.TrimSpace(act.Path)
		if strings.EqualFold(p, "none") {
			b.mu.Lock()
			b.avatarHash = "none"
			b.avatarBytes = nil
			b.mu.Unlock()
		} else if p != "" {
			if err := b.setAvatarFile(p); err != nil {
				log.Printf("set_avatar error: %v", err)
			}
		}
	case "look_at":
		b.mu.Lock()
		dx := float64(sanitizeF32(act.X, b.pos[0]) - b.pos[0])
		dz := float64(sanitizeF32(act.Z, b.pos[2]) - b.pos[2])
		if math.Hypot(dx, dz) > 0.001 {
			ny := float32(math.Atan2(dx, dz) * (180.0 / math.Pi))
			b.yaw = ny
			b.desiredYaw = ny
		}
		b.mu.Unlock()
	case "set_anim":
		b.mu.Lock()
		b.animClip = act.Clip
		b.mu.Unlock()
	case "set_night_glitch":
		b.mu.Lock()
		m := strings.ToLower(strings.TrimSpace(act.Mode))
		switch m {
		case "on", "true", "enable":
			b.nightGlitch = true
		case "now", "force":
			b.nightGlitchForce = true
			b.nextGlitchBurstAt = time.Now()
		case "chat_on":
			b.nightGlitchChat = true
		case "chat_off":
			b.nightGlitchChat = false
		default:
			b.nightGlitch = false
			b.nightGlitchForce = false
			b.clearNightGlitchBurstLocked()
		}
		if m != "now" && m != "force" {
			b.persistConfigLocked()
		}
		b.mu.Unlock()
	}
}

type LlamaChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type LlamaChatRequest struct {
	Model       string             `json:"model"`
	Messages    []LlamaChatMessage `json:"messages"`
	Temperature float64            `json:"temperature"`
	MaxTokens   int                `json:"max_tokens"`
}

type LlamaChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

func extractFirstJSONObject(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	for {
		lo := strings.ToLower(s)
		sIdx := strings.Index(lo, "<think>")
		eIdx := strings.Index(lo, "</think>")
		if sIdx != -1 && eIdx != -1 && eIdx > sIdx {
			s = strings.TrimSpace(s[:sIdx] + " " + s[eIdx+len("</think>"):])
			continue
		}
		break
	}
	if strings.HasPrefix(s, "```") {
		if nl := strings.Index(s, "\n"); nl != -1 {
			s = s[nl+1:]
		}
		s = strings.TrimSuffix(strings.TrimSpace(s), "```")
		s = strings.TrimSpace(s)
	}
	start := strings.IndexByte(s, '{')
	if start == -1 {
		return "", fmt.Errorf("no JSON object in LLM output: %q", raw)
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		ch := s[i]
		if esc {
			esc = false
			continue
		}
		if inStr {
			if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inStr = false
			}
			continue
		}
		if ch == '"' {
			inStr = true
		} else if ch == '{' {
			depth++
		} else if ch == '}' {
			depth--
			if depth == 0 {
				cand := s[start : i+1]
				if json.Valid([]byte(cand)) {
					return cand, nil
				}
				return "", fmt.Errorf("invalid JSON object from LLM: %q", cand)
			}
		}
	}
	return "", fmt.Errorf("unterminated JSON object in LLM output: %q", raw)
}

func normalizeLlamaEndpoint(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		u = "http://" + u
	}
	u = strings.TrimRight(u, "/")
	if !strings.HasSuffix(u, "/v1/chat/completions") {
		u += "/v1/chat/completions"
	}
	return u
}

func queryLlamaAction(client *http.Client, endpoint, model, persona string, history []LlamaChatMessage, prompt string) (AgentAction, error) {
	sysPrompt := persona + "\n" +
		"Respond with ONLY ONE valid JSON action on a single line (no markdown fences). Valid actions:\n" +
		`{"type":"say","channel":"global","text":"Hello traveler!"}` + "\n" +
		`{"type":"say","channel":"proximity","text":"Step closer!"}` + "\n" +
		`{"type":"follow","target":"PlayerNick"}` + "\n" +
		`{"type":"set_mode","mode":"stationary"}` + "\n" +
		`{"type":"set_mode","mode":"wander"}` + "\n" +
		`{"type":"set_mode","mode":"fly"}` + "\n" +
		`{"type":"set_mode","mode":"player"}` + "\n" +
		`{"type":"move_rel","dx":2.0,"dy":0,"dz":-1.5}`

	reqBody := LlamaChatRequest{
		Model:       model,
		Temperature: 0.5,
		MaxTokens:   140,
		Messages:    append(append([]LlamaChatMessage{{Role: "system", Content: sysPrompt}}, history...), LlamaChatMessage{Role: "user", Content: prompt}),
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return AgentAction{}, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return AgentAction{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return AgentAction{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return AgentAction{}, fmt.Errorf("llama HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	var parsed LlamaChatResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&parsed); err != nil {
		return AgentAction{}, err
	}
	if len(parsed.Choices) == 0 {
		return AgentAction{}, fmt.Errorf("empty choices from llama-server")
	}
	jsonObj, err := extractFirstJSONObject(parsed.Choices[0].Message.Content)
	if err != nil {
		return AgentAction{}, err
	}
	var act AgentAction
	if err := json.Unmarshal([]byte(jsonObj), &act); err != nil {
		return AgentAction{}, err
	}
	return act, nil
}

type NPCScheduleSlot struct {
	StartHour int    `json:"start_hour"`
	EndHour   int    `json:"end_hour"`
	Mode      string `json:"mode,omitempty"`
	Persona   string `json:"persona,omitempty"`
	Avatar    string `json:"avatar,omitempty"`
}

type NPCConfig struct {
	Server            string                 `json:"server"`
	Nick              string                 `json:"nick"`
	Profile           string                 `json:"profile"`
	OwnerPubKey       string                 `json:"owner_pubkey,omitempty"`
	Mode              string                 `json:"mode"`
	Avatar            string                 `json:"avatar"`
	Scale             float64                `json:"scale"`
	X                 float64                `json:"x"`
	Y                 float64                `json:"y"`
	Z                 float64                `json:"z"`
	Yaw               float64                `json:"yaw"`
	Radius            float64                `json:"radius"`
	FlyHeight         float64                `json:"fly_height,omitempty"`
	Speed             float64                `json:"speed"`
	Llama             string                 `json:"llama"`
	LlamaModel        string                 `json:"llama_model"`
	Persona           string                 `json:"persona"`
	AllowNPCChat      bool                   `json:"allow_npc_chat"`
	Greeting          string                 `json:"greeting,omitempty"`
	NightGlitch       bool                   `json:"night_glitch,omitempty"`
	NightGlitchChat   bool                   `json:"night_glitch_chat,omitempty"`
	NightGlitchTZ     string                 `json:"night_glitch_tz,omitempty"`
	LlamaTimeoutSec   int                    `json:"llama_timeout_sec,omitempty"`
	ProximityGreeting string                 `json:"proximity_greeting,omitempty"`
	MaxPropsPerPlayer int                    `json:"max_props_per_player,omitempty"`
	Waypoints         [][]float64            `json:"waypoints,omitempty"`
	WaypointLines     []string               `json:"waypoint_lines,omitempty"`
	WaypointDwellSec  int                    `json:"waypoint_dwell_sec,omitempty"`
	PropReactLines    []string               `json:"prop_react_lines,omitempty"`
	LoreLines         []string               `json:"lore_lines,omitempty"`
	IdleLines         []string               `json:"idle_lines,omitempty"`
	IdleIntervalSec   int                    `json:"idle_interval_sec,omitempty"`
	KeywordTriggers   map[string]AgentAction `json:"keyword_triggers,omitempty"`
	PersistMemory     bool                   `json:"persist_memory,omitempty"`
	LLMRateLimitSec   int                    `json:"llm_rate_limit_sec,omitempty"`
	Schedule          []NPCScheduleSlot      `json:"schedule,omitempty"`
	PropsDir          string                 `json:"props_dir,omitempty"`
	Props             []NPCPropConfig        `json:"props,omitempty"`
}

func defaultNPCConfig() NPCConfig {
	return NPCConfig{
		Server:            "127.0.0.1:7777",
		Nick:              "[NPC] GuideBot",
		Profile:           "npc1",
		OwnerPubKey:       "",
		Mode:              "stationary",
		Avatar:            "",
		Scale:             1.0,
		X:                 0.0,
		Y:                 1.65,
		Z:                 8.0,
		Yaw:               0.0,
		Radius:            6.0,
		FlyHeight:         6.0,
		Speed:             3.5,
		Llama:             "http://127.0.0.1:8080",
		LlamaModel:        "local",
		Persona:           "You are a helpful retro-futuristic plaza guide in rektor87.",
		AllowNPCChat:      false,
		Greeting:          "",
		NightGlitch:       false,
		NightGlitchChat:   true,
		NightGlitchTZ:     "",
		LlamaTimeoutSec:   25,
		ProximityGreeting: "",
		MaxPropsPerPlayer: 0,
		Waypoints:         nil,
		PropsDir:          "./props",
		Props:             nil,
	}
}

func loadNPCConfigFile(path string, cfg *NPCConfig) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, cfg)
}

func writeNPCConfigFile(path string, cfg NPCConfig) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, b, 0644); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func (b *NPCBot) persistConfigLocked() {
	if strings.TrimSpace(b.configPath) == "" {
		return
	}
	snap := b.baseCfg
	snap.Mode = b.mode
	snap.X = float64(b.homePos[0])
	snap.Y = float64(b.homePos[1])
	snap.Z = float64(b.homePos[2])
	snap.Radius = float64(b.wanderRadius)
	snap.NightGlitch = b.nightGlitch
	snap.NightGlitchChat = b.nightGlitchChat
	if err := writeNPCConfigFile(b.configPath, snap); err != nil {
		log.Printf("warning: failed saving NPC config %s: %v", b.configPath, err)
	}
}

func clampNPCScale(v float64) float32 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 1.0
	}
	if v < 0.25 {
		return 0.25
	}
	if v > 4.0 {
		return 4.0
	}
	return float32(v)
}

// normalizeWSAddr turns "host[:port][/world]" into the WebSocket URL and the bare
// host that the login signature is bound to.
func normalizeWSAddr(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "ws://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimSuffix(s, "/world.toml")
	s = strings.TrimRight(s, "/")
	if s == "" {
		s = "127.0.0.1:7777"
	}
	hostPort, world, _ := strings.Cut(s, "/")
	if !strings.Contains(hostPort, ":") {
		hostPort += ":7777"
	}
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil && h != "" {
		host = h
	}
	wsURL := "ws://" + hostPort + "/"
	if world != "" {
		wsURL += strings.ToLower(world) + "/"
	}
	return wsURL, host
}

func main() {
	cfg := defaultNPCConfig()
	configFlag := flag.String("config", "", "Path to JSON config file (auto-loads ./npc.json if present)")
	initConfigFlag := flag.String("init-config", "", "Write a starter JSON config file to this path and exit")
	serverFlag := flag.String("server", cfg.Server, "rektor87 server host:port")
	nickFlag := flag.String("nick", cfg.Nick, "NPC display name")
	profileFlag := flag.String("profile", cfg.Profile, "Profile folder suffix (~/.rektor87-npc-<profile>)")
	modeFlag := flag.String("mode", cfg.Mode, "Behavior mode: stationary | wander | fly | player")
	avatarFlag := flag.String("avatar", cfg.Avatar, "Path to local .glb avatar file to equip and stream to players")
	avatarScaleFlag := flag.Float64("scale", cfg.Scale, "Avatar scale multiplier (0.25 to 4.0)")
	spawnX := flag.Float64("x", cfg.X, "Home/spawn X coordinate")
	spawnY := flag.Float64("y", cfg.Y, "Home/spawn Y coordinate")
	spawnZ := flag.Float64("z", cfg.Z, "Home/spawn Z coordinate")
	yawFlag := flag.Float64("yaw", cfg.Yaw, "Initial facing yaw in degrees")
	radiusFlag := flag.Float64("radius", cfg.Radius, "Wander/fly radius around home (x, y, z)")
	flyHeightFlag := flag.Float64("fly-height", cfg.FlyHeight, "Max altitude offset above home Y when -mode fly or player")
	speedFlag := flag.Float64("speed", cfg.Speed, "Movement speed in units/sec")
	llamaFlag := flag.String("llama", "", "Optional llama.cpp server URL (e.g. http://127.0.0.1:8080) for built-in AI chat & actions")
	llamaModelFlag := flag.String("llama-model", cfg.LlamaModel, "Model name passed to llama-server")
	llamaTimeoutFlag := flag.Int("llama-timeout", cfg.LlamaTimeoutSec, "Timeout in seconds for llama.cpp requests")
	personaFlag := flag.String("persona", cfg.Persona, "System persona prompt when -llama is enabled")
	allowNPCChatFlag := flag.Bool("allow-npc-chat", cfg.AllowNPCChat, "Allow replying to other [NPC] speakers when -llama is enabled")
	greetingFlag := flag.String("greeting", cfg.Greeting, "Optional chat line spoken automatically when connecting")
	nightGlitchFlag := flag.Bool("night-glitch", cfg.NightGlitch, "Arm erratic possession glitch behavior during 01:00-03:00")
	nightGlitchChatFlag := flag.Bool("night-glitch-chat", cfg.NightGlitchChat, "Allow eerie proximity chat lines during 01:00-03:00 glitch bursts")
	nightGlitchTZFlag := flag.String("night-glitch-tz", cfg.NightGlitchTZ, "Optional IANA timezone for 01:00-03:00 window (default local)")
	propsDirFlag := flag.String("props-dir", cfg.PropsDir, "Directory of .glb props to auto-load for player requests")
	flag.Parse()

	log.SetFlags(log.Ldate | log.Ltime)

	if strings.TrimSpace(*initConfigFlag) != "" {
		outCfg := strings.TrimSpace(*initConfigFlag)
		if err := writeNPCConfigFile(outCfg, cfg); err != nil {
			log.Fatalf("failed writing starter config %s: %v", outCfg, err)
		}
		log.Printf("Wrote starter NPC JSON config to %s", outCfg)
		return
	}

	cfgPath := strings.TrimSpace(*configFlag)
	if cfgPath == "" {
		if _, err := os.Stat("npc.json"); err == nil {
			cfgPath = "npc.json"
		}
	}
	if cfgPath != "" {
		if err := loadNPCConfigFile(cfgPath, &cfg); err != nil {
			log.Fatalf("failed loading config %s: %v", cfgPath, err)
		}
		log.Printf("Loaded NPC config from %s", cfgPath)
	} else {
		cfg.Llama = ""
	}

	// Explicitly passed CLI flags override JSON config values
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "server":
			cfg.Server = *serverFlag
		case "nick":
			cfg.Nick = *nickFlag
		case "profile":
			cfg.Profile = *profileFlag
		case "mode":
			cfg.Mode = *modeFlag
		case "avatar":
			cfg.Avatar = *avatarFlag
		case "scale":
			cfg.Scale = *avatarScaleFlag
		case "x":
			cfg.X = *spawnX
		case "y":
			cfg.Y = *spawnY
		case "z":
			cfg.Z = *spawnZ
		case "yaw":
			cfg.Yaw = *yawFlag
		case "radius":
			cfg.Radius = *radiusFlag
		case "fly-height":
			cfg.FlyHeight = *flyHeightFlag
		case "speed":
			cfg.Speed = *speedFlag
		case "llama":
			cfg.Llama = *llamaFlag
		case "llama-model":
			cfg.LlamaModel = *llamaModelFlag
		case "llama-timeout":
			cfg.LlamaTimeoutSec = *llamaTimeoutFlag
		case "persona":
			cfg.Persona = *personaFlag
		case "allow-npc-chat":
			cfg.AllowNPCChat = *allowNPCChatFlag
		case "greeting":
			cfg.Greeting = *greetingFlag
		case "night-glitch":
			cfg.NightGlitch = *nightGlitchFlag
		case "night-glitch-chat":
			cfg.NightGlitchChat = *nightGlitchChatFlag
		case "night-glitch-tz":
			cfg.NightGlitchTZ = *nightGlitchTZFlag
		case "props-dir":
			cfg.PropsDir = *propsDirFlag
		}
	})

	if strings.TrimSpace(cfg.Server) == "" {
		cfg.Server = "127.0.0.1:7777"
	}
	if strings.TrimSpace(cfg.Nick) == "" {
		cfg.Nick = "[NPC] GuideBot"
	}
	if strings.TrimSpace(cfg.Profile) == "" {
		cfg.Profile = "npc1"
	}
	if cfg.Speed <= 0 {
		cfg.Speed = 3.5
	}
	if cfg.Radius <= 0 {
		cfg.Radius = 6.0
	}
	if strings.TrimSpace(cfg.LlamaModel) == "" {
		cfg.LlamaModel = "local"
	}

	if cfg.FlyHeight < 0 {
		cfg.FlyHeight = 0
	} else if cfg.FlyHeight > 100 {
		cfg.FlyHeight = 100
	}
	mode, okMode := normalizeNPCMode(cfg.Mode)
	if !okMode {
		log.Fatalf("invalid mode %q (expected stationary, wander, fly, or player)", cfg.Mode)
	}

	home, _ := os.UserHomeDir()
	profileDir := filepath.Join(home, ".rektor87-npc-"+filepath.Base(cfg.Profile))
	kp, err := loadOrCreateNPCKeypair(profileDir)
	if err != nil {
		log.Fatalf("keypair error: %v", err)
	}

	wsURL, hostDomain := normalizeWSAddr(cfg.Server)
	if _, err := url.Parse(wsURL); err != nil {
		log.Fatalf("invalid server url: %v", err)
	}
	llamaEndpoint := normalizeLlamaEndpoint(cfg.Llama)
	llamaTimeout := time.Duration(cfg.LlamaTimeoutSec) * time.Second
	if llamaTimeout <= 0 {
		llamaTimeout = 25 * time.Second
	}
	llamaClient := &http.Client{Timeout: llamaTimeout}
	llmSem := make(chan struct{}, 2)
	if llamaEndpoint != "" {
		log.Printf("Built-in llama.cpp agent enabled -> %s (model=%s)", llamaEndpoint, cfg.LlamaModel)
	}

	glitchLoc := time.Local
	if tz := strings.TrimSpace(cfg.NightGlitchTZ); tz != "" {
		if loadedLoc, err := time.LoadLocation(tz); err == nil {
			glitchLoc = loadedLoc
		} else {
			log.Printf("warning: invalid night_glitch_tz %q (%v), falling back to local time", tz, err)
		}
	}
	homePos := [3]float32{
		sanitizeF32(float32(cfg.X), 0),
		sanitizeF32(float32(cfg.Y), 1.65),
		sanitizeF32(float32(cfg.Z), 8),
	}
	var parsedWaypoints [][3]float32
	for _, wp := range cfg.Waypoints {
		if len(wp) == 3 {
			parsedWaypoints = append(parsedWaypoints, [3]float32{
				sanitizeF32(float32(wp[0]), homePos[0]),
				sanitizeF32(float32(wp[1]), homePos[1]),
				sanitizeF32(float32(wp[2]), homePos[2]),
			})
		}
	}
	bot := &NPCBot{
		configPath:        cfgPath,
		baseCfg:           cfg,
		nightGlitch:       cfg.NightGlitch,
		nightGlitchChat:   cfg.NightGlitchChat,
		nightGlitchLoc:    glitchLoc,
		nextGlitchBurstAt: time.Now().Add(8 * time.Second),
		nextGlitchChatAt:  time.Now().Add(15 * time.Second),
		nick:              cfg.Nick,
		persona:           cfg.Persona,
		ownerPubKey:       strings.TrimSpace(cfg.OwnerPubKey),
		mode:              mode,
		homePos:           homePos,
		wanderRadius:      sanitizeF32(float32(cfg.Radius), 6.0),
		flyHeight:         sanitizeF32(float32(cfg.FlyHeight), 6.0),
		nextWanderAt:      time.Now().Add(2 * time.Second),
		waypoints:         parsedWaypoints,
		waypointLines:     cfg.WaypointLines,
		waypointDwell:     time.Duration(cfg.WaypointDwellSec) * time.Second,
		propReactLines:    cfg.PropReactLines,
		maxPropsPerPlayer: cfg.MaxPropsPerPlayer,
		peerGiveCount:     make(map[string]int),
		proximityGreeting: strings.TrimSpace(cfg.ProximityGreeting),
		greetedPeers:      make(map[string]time.Time),
		loreLines:         cfg.LoreLines,
		idleLines:         cfg.IdleLines,
		idleInterval:      time.Duration(maxIntNPC(15, cfg.IdleIntervalSec)) * time.Second,
		nextIdleChatAt:    time.Now().Add(20 * time.Second),
		lingerSince:       make(map[string]time.Time),
		keywordTriggers:   cfg.KeywordTriggers,
		schedule:          cfg.Schedule,
		activeSchedIdx:    -1,
		llmCooldown:       time.Duration(maxIntNPC(1, cfg.LLMRateLimitSec)) * time.Second,
		lastPeerLLMAt:     make(map[string]time.Time),
		lastEmoteWaveAt:   make(map[string]time.Time),
		chatHistory:       make(map[string][]LlamaChatMessage),
		avatarHash:        "none",
		avatarScale:       clampNPCScale(cfg.Scale),
		pos:               homePos,
		yaw:               sanitizeF32(float32(cfg.Yaw), 0),
		desiredYaw:        sanitizeF32(float32(cfg.Yaw), 0),
		lookSweepAt:       time.Now().Add(3 * time.Second),
		animClip:          0,
		peers:             make(map[string]PeerInfo),
		kp:                kp,
		propsByName:       make(map[string]LoadedProp),
		assetsByHash:      make(map[string][]byte),
		propLastGive:      make(map[string]map[string]time.Time),
		pendingTrades:     make(map[string]LoadedProp),
		streamSem:         make(chan struct{}, 4),
		outEventsCh:       make(chan map[string]any, 64),
	}

	if strings.TrimSpace(cfg.Avatar) != "" {
		if err := bot.setAvatarFile(cfg.Avatar); err != nil {
			log.Fatalf("failed loading avatar %s: %v", cfg.Avatar, err)
		}
	}
	if len(cfg.Props) > 0 || strings.TrimSpace(cfg.PropsDir) != "" {
		bot.registerPropCatalog(cfg.Props, cfg.PropsDir)
	}
	bot.mu.Lock()
	pCount := len(bot.propsByName)
	bot.mu.Unlock()
	if cfg.PersistMemory {
		bot.memoryPath = filepath.Join(profileDir, "memory.json")
		if mb, err := os.ReadFile(bot.memoryPath); err == nil {
			_ = json.Unmarshal(mb, &bot.chatHistory)
		}
	}
	log.Printf("NPC identity pubkey: %s | Prop catalog ready: %d prop(s) loaded", kp.PubHex(), pCount)

	// Emit outbound events as JSON lines on stdout for LLM / llama.cpp bridge
	go func() {
		enc := json.NewEncoder(os.Stdout)
		for ev := range bot.outEventsCh {
			_ = enc.Encode(ev)
		}
	}()

	// Read agent actions as JSON lines from stdin
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), 512*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var act AgentAction
			if err := json.Unmarshal([]byte(line), &act); err != nil {
				if llamaEndpoint != "" && !strings.HasPrefix(strings.TrimSpace(line), "{") {
					act = AgentAction{Type: "say", Text: line, Channel: "proximity"}
				} else {
					log.Printf("bad action JSON: %v", err)
					continue
				}
			}
			bot.applyAction(act)
		}
		if err := sc.Err(); err != nil {
			log.Printf("stdin scanner error: %v", err)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
		bot.emitEvent(map[string]any{"event": "disconnected", "nick": bot.nick, "pubkey": kp.PubHex(), "reason": "shutdown"})
		_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Going offline."})
		time.Sleep(100 * time.Millisecond)
		bot.mu.Lock()
		c := bot.conn
		bot.mu.Unlock()
		if c != nil {
			bot.writeMu.Lock()
			_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "shutdown"), time.Now().Add(1*time.Second))
			_ = c.Close()
			bot.writeMu.Unlock()
		}
	}()

	// Behavior & STATE tick loop (stationary, wander, 3D fly, or simulated player + LLM actions)
	go func() {
		rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		last := time.Now()
		moveSpeedMult := float32(1.0)
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				dt := float32(now.Sub(last).Seconds())
				last = now
				if dt > 0.2 {
					dt = 0.2
				}
				bot.mu.Lock()
				for pub, p := range bot.peers {
					if !p.LastSeen.IsZero() && now.Sub(p.LastSeen) > 45*time.Second {
						delete(bot.peers, pub)
					}
				}
				if len(bot.schedule) > 0 {
					curH := now.Hour()
					matchedSlot := -1
					for idxS, sl := range bot.schedule {
						inWin := false
						if sl.StartHour <= sl.EndHour {
							inWin = curH >= sl.StartHour && curH < sl.EndHour
						} else {
							inWin = curH >= sl.StartHour || curH < sl.EndHour
						}
						if inWin {
							matchedSlot = idxS
							break
						}
					}
					if matchedSlot != -1 && matchedSlot != bot.activeSchedIdx {
						bot.activeSchedIdx = matchedSlot
						sl := bot.schedule[matchedSlot]
						if mNorm, okM := normalizeNPCMode(sl.Mode); okM {
							bot.mode = mNorm
						}
						if strings.TrimSpace(sl.Persona) != "" {
							bot.persona = strings.TrimSpace(sl.Persona)
						}
						if strings.TrimSpace(sl.Avatar) != "" {
							go func(avP string) { _ = bot.setAvatarFile(avP) }(sl.Avatar)
						}
					}
				}
				// If following a player, keep updating target position to ~2.2m from them
				if bot.followPub != "" {
					if fp, ok := bot.peers[bot.followPub]; ok && len(fp.Pos) == 3 {
						dx := fp.Pos[0] - bot.pos[0]
						dz := fp.Pos[2] - bot.pos[2]
						dist := float32(math.Hypot(float64(dx), float64(dz)))
						moveSpeedMult = 1.0
						if dist > 2.2 {
							bot.targetPos = [3]float32{fp.Pos[0] - (dx/dist)*2.0, fp.Pos[1], fp.Pos[2] - (dz/dist)*2.0}
							bot.hasTarget = true
						} else {
							bot.hasTarget = false
							bot.animClip = 0
							if dist > 0.05 {
								bot.desiredYaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
							}
						}
					} else {
						bot.followPub = ""
						bot.hasTarget = false
						bot.animClip = 0
						// Return cleanly to ground height if left mid-air in ground modes
						if (bot.mode == "stationary" || bot.mode == "wander") && math.Abs(float64(bot.pos[1]-bot.homePos[1])) > 0.05 {
							bot.targetPos = [3]float32{bot.pos[0], bot.homePos[1], bot.pos[2]}
							bot.hasTarget = true
						}
					}
				} else if bot.mode == "wander" && !bot.hasTarget && now.After(bot.nextWanderAt) {
					moveSpeedMult = 1.0
					if len(bot.waypoints) > 0 {
						wp := bot.waypoints[bot.waypointIdx%len(bot.waypoints)]
						bot.waypointIdx = (bot.waypointIdx + 1) % len(bot.waypoints)
						bot.targetPos = wp
					} else {
						ang := rng.Float64() * 2.0 * math.Pi
						r := math.Sqrt(rng.Float64()) * float64(bot.wanderRadius)
						bot.targetPos = [3]float32{
							bot.homePos[0] + float32(math.Cos(ang)*r),
							bot.homePos[1],
							bot.homePos[2] + float32(math.Sin(ang)*r),
						}
					}
					bot.hasTarget = true
					bot.nextWanderAt = now.Add(time.Duration(3+rng.Intn(6)) * time.Second)
				} else if bot.mode == "fly" {
					if !bot.hasTarget {
						if now.After(bot.nextWanderAt) {
							ang := rng.Float64() * 2.0 * math.Pi
							r := math.Sqrt(rng.Float64()) * float64(bot.wanderRadius)
							alt := float32(rng.Float64()) * bot.flyHeight
							moveSpeedMult = 1.15
							bot.targetPos = [3]float32{
								bot.homePos[0] + float32(math.Cos(ang)*r),
								bot.homePos[1] + alt,
								bot.homePos[2] + float32(math.Sin(ang)*r),
							}
							bot.hasTarget = true
							bot.nextWanderAt = now.Add(time.Duration(2+rng.Intn(5)) * time.Second)
						} else if now.After(bot.lookSweepAt) {
							bot.desiredYaw = float32(rng.Float64()*360.0 - 180.0)
							bot.lookSweepAt = now.Add(time.Duration(2+rng.Intn(4)) * time.Second)
						}
					}
				} else if bot.mode == "player" {
					if !bot.hasTarget {
						if now.After(bot.nextWanderAt) {
							roll := rng.Float64()
							var activePeers []PeerInfo
							for _, p := range bot.peers {
								if len(p.Pos) == 3 {
									activePeers = append(activePeers, p)
								}
							}
							if len(activePeers) > 0 && roll < 0.35 {
								// Walk or glide over near a random peer to hang out briefly
								pick := activePeers[rng.Intn(len(activePeers))]
								ang := rng.Float64() * 2.0 * math.Pi
								off := float32(1.8 + rng.Float64()*1.6)
								ty := pick.Pos[1]
								if bot.flyHeight > 0.5 && rng.Float64() < 0.3 {
									ty += float32(1.0 + rng.Float64()*float64(bot.flyHeight*0.6))
									moveSpeedMult = 1.35
								} else {
									moveSpeedMult = 1.0
								}
								bot.targetPos = [3]float32{
									pick.Pos[0] + float32(math.Cos(ang))*off,
									ty,
									pick.Pos[2] + float32(math.Sin(ang))*off,
								}
							} else {
								// Free-roam around home radius, mixing ground strolls, sprints, and aerial hops
								ang := rng.Float64() * 2.0 * math.Pi
								r := math.Sqrt(rng.Float64()) * float64(bot.wanderRadius)
								ty := bot.homePos[1]
								if bot.flyHeight > 0.5 && roll >= 0.65 {
									ty += float32(0.8 + rng.Float64()*float64(bot.flyHeight))
									moveSpeedMult = 1.45
								} else if roll >= 0.50 {
									moveSpeedMult = 1.55
								} else {
									moveSpeedMult = 0.95
								}
								bot.targetPos = [3]float32{
									bot.homePos[0] + float32(math.Cos(ang)*r),
									ty,
									bot.homePos[2] + float32(math.Sin(ang)*r),
								}
							}
							bot.hasTarget = true
							bot.nextWanderAt = now.Add(time.Duration(2+rng.Intn(7)) * time.Second)
						} else if now.After(bot.lookSweepAt) {
							// Look toward a nearby player or glance around naturally while paused
							bestD := float32(12.0)
							foundPeer := false
							for _, p := range bot.peers {
								if len(p.Pos) != 3 {
									continue
								}
								dx := p.Pos[0] - bot.pos[0]
								dz := p.Pos[2] - bot.pos[2]
								d := float32(math.Hypot(float64(dx), float64(dz)))
								if d > 0.1 && d < bestD {
									bestD = d
									bot.desiredYaw = float32(math.Atan2(float64(dx), float64(dz))*(180.0/math.Pi) + (rng.Float64()*24.0 - 12.0))
									foundPeer = true
								}
							}
							if !foundPeer {
								bot.desiredYaw = float32(rng.Float64()*360.0 - 180.0)
							}
							bot.lookSweepAt = now.Add(time.Duration(1+rng.Intn(4)) * time.Second)
						}
					}
				} else if bot.mode == "stationary" && !bot.hasTarget {
					// Face nearest player within 10m while standing in place
					bestD := float32(10.0)
					for _, p := range bot.peers {
						if len(p.Pos) != 3 {
							continue
						}
						dx := p.Pos[0] - bot.pos[0]
						dz := p.Pos[2] - bot.pos[2]
						d := float32(math.Hypot(float64(dx), float64(dz)))
						if d > 0.05 && d < bestD {
							bestD = d
							bot.desiredYaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
						}
					}
				}

				if bot.hasTarget {
					dx := bot.targetPos[0] - bot.pos[0]
					dy := bot.targetPos[1] - bot.pos[1]
					dz := bot.targetPos[2] - bot.pos[2]
					dist := float32(math.Sqrt(float64(dx*dx + dy*dy + dz*dz)))
					step := float32(cfg.Speed) * moveSpeedMult * dt
					if dist <= step || dist < 0.05 {
						bot.pos = bot.targetPos
						bot.hasTarget = false
						bot.animClip = 0
						if len(bot.waypoints) > 0 {
							if len(bot.waypointLines) > 0 {
								prevIdx := (bot.waypointIdx - 1 + len(bot.waypoints)) % len(bot.waypoints)
								if prevIdx < len(bot.waypointLines) && strings.TrimSpace(bot.waypointLines[prevIdx]) != "" {
									bot.pendingWPLine = strings.TrimSpace(bot.waypointLines[prevIdx])
								}
							}
							if bot.waypointDwell > 0 {
								bot.nextWanderAt = now.Add(bot.waypointDwell)
							}
						}
					} else {
						bot.pos[0] += (dx / dist) * step
						bot.pos[1] += (dy / dist) * step
						bot.pos[2] += (dz / dist) * step
						if math.Hypot(float64(dx), float64(dz)) > 0.001 {
							bot.desiredYaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
						}
						if moveSpeedMult > 1.3 || bot.pos[1] > bot.homePos[1]+0.4 {
							bot.animClip = 2
						} else {
							bot.animClip = 1
						}
					}
				}

				yawAlpha := float32(math.Min(1.0, float64(dt)*8.0))
				bot.yaw = lerpAngleDegNPC(bot.yaw, bot.desiredYaw, yawAlpha)

				sendY := bot.pos[1]
				if !bot.hasTarget && bot.pos[1] > bot.homePos[1]+0.25 {
					// Subtle hover bob when idling mid-air in fly/player mode
					sendY += float32(math.Sin(float64(now.UnixNano())/1e9*2.4)) * 0.08
				}

				// Armed 01:00-03:00 possession/glitch burst handler (uses standard STATE & CHAT only)
				var glitchChatLine string
				if bot.isNightGlitchWindowLocked(now) {
					if bot.glitchBurstActive {
						if now.After(bot.glitchBurstUntil) {
							bot.clearNightGlitchBurstLocked()
							sendY = bot.pos[1]
							bot.nextGlitchBurstAt = now.Add(time.Duration(10+rng.Intn(22)) * time.Second)
						} else {
							// Erratic micro-lurches, rapid yaw snaps, and clip whiplash around anchor
							jx := float32(rng.Float64()*2.8 - 1.4)
							jz := float32(rng.Float64()*2.8 - 1.4)
							jy := float32(rng.Float64() * 0.75)
							if rng.Float64() < 0.35 {
								// Snap violently back to anchor as if resisting possession
								bot.pos = bot.glitchAnchor
							} else {
								bot.pos[0] = bot.glitchAnchor[0] + jx
								bot.pos[1] = bot.glitchAnchor[1] + jy
								bot.pos[2] = bot.glitchAnchor[2] + jz
							}
							sendY = bot.pos[1]
							bot.yaw = float32(rng.Float64()*360.0 - 180.0)
							bot.desiredYaw = bot.yaw
							bot.animClip = rng.Intn(3)
						}
					} else if len(bot.peers) > 0 && now.After(bot.nextGlitchBurstAt) {
						bot.glitchAnchor = bot.pos
						bot.glitchBurstActive = true
						bot.glitchBurstUntil = now.Add(time.Duration(1200+rng.Intn(2200)) * time.Millisecond)
						if bot.nightGlitchChat && now.After(bot.nextGlitchChatAt) && rng.Float64() < 0.45 {
							lines := []string{
								"...wait, why am I moving like that?",
								"01:00... something's in the local buffer",
								"not me—stop pulling",
								"WHO IS DRIVING THIS",
								"signal drift... hold on...",
								"do not stay on past 3",
							}
							glitchChatLine = lines[rng.Intn(len(lines))]
							bot.nextGlitchChatAt = now.Add(time.Duration(55+rng.Intn(65)) * time.Second)
						}
					}
				} else if bot.glitchBurstActive {
					// 03:00 arrived or switch disabled mid-burst: clean immediate restore
					bot.clearNightGlitchBurstLocked()
					sendY = bot.pos[1]
				}

				msg := NPCWireMsg{
					Type:       "STATE",
					Nick:       bot.nick,
					AvatarHash: bot.avatarHash,
					Pos:        []float32{bot.pos[0], sendY, bot.pos[2]},
					Yaw:        bot.yaw,
					AnimClip:   bot.animClip,
					Scale:      bot.avatarScale,
				}
				var idleMsg string
				var lingerMsg string
				for pub, p := range bot.peers {
					if len(p.Pos) != 3 || strings.HasPrefix(p.Nick, "[NPC]") {
						continue
					}
					if math.Hypot(float64(p.Pos[0]-bot.pos[0]), float64(p.Pos[2]-bot.pos[2])) <= 4.5 {
						if seenAt, okL := bot.lingerSince[pub]; !okL {
							bot.lingerSince[pub] = now
						} else if now.Sub(seenAt) >= 15*time.Second && time.Since(bot.lastLingerLineAt) >= 45*time.Second {
							bot.lastLingerLineAt = now
							bot.lingerSince[pub] = now
							lingerMsg = fmt.Sprintf("Still hanging around, %s?", p.Nick)
						}
					} else {
						delete(bot.lingerSince, pub)
					}
				}
				if len(bot.idleLines) > 0 && !bot.glitchBurstActive && now.After(bot.nextIdleChatAt) {
					hasNearbyHuman := false
					for _, p := range bot.peers {
						if len(p.Pos) == 3 && !strings.HasPrefix(p.Nick, "[NPC]") {
							if math.Hypot(float64(p.Pos[0]-bot.pos[0]), float64(p.Pos[2]-bot.pos[2])) <= 12.0 {
								hasNearbyHuman = true
								break
							}
						}
					}
					if hasNearbyHuman {
						if len(bot.loreLines) > 0 && rng.Float64() < 0.45 {
							lLine := bot.loreLines[bot.loreIdx%len(bot.loreLines)]
							bot.loreIdx++
							if bot.isNightGlitchWindowLocked(now) {
								lLine = "[STATIC] " + lLine
							}
							idleMsg = lLine
						} else {
							idleMsg = bot.idleLines[rng.Intn(len(bot.idleLines))]
						}
						bot.nextIdleChatAt = now.Add(bot.idleInterval)
					}
				}
				var greetMsg string
				if bot.proximityGreeting != "" && !bot.glitchBurstActive {
					for pub, p := range bot.peers {
						if len(p.Pos) != 3 || strings.HasPrefix(p.Nick, "[NPC]") {
							continue
						}
						dx := p.Pos[0] - bot.pos[0]
						dz := p.Pos[2] - bot.pos[2]
						if math.Hypot(float64(dx), float64(dz)) <= 5.5 {
							if lastG, ok := bot.greetedPeers[pub]; !ok || now.Sub(lastG) > 5*time.Minute {
								bot.greetedPeers[pub] = now
								greetMsg = strings.ReplaceAll(bot.proximityGreeting, "{nick}", p.Nick)
								break
							}
						}
					}
				}
				wpLine := bot.pendingWPLine
				bot.pendingWPLine = ""
				bot.mu.Unlock()
				bot.sendJSON(msg)
				if wpLine != "" {
					_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: wpLine})
				}
				if greetMsg != "" {
					_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: greetMsg})
				} else if lingerMsg != "" {
					_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: lingerMsg})
				} else if idleMsg != "" {
					_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: idleMsg})
				}
				if glitchChatLine != "" {
					_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: glitchChatLine})
				}
			}
		}
	}()

	// Connection & read loop with automatic reconnect
	for ctx.Err() == nil {
		dialer := websocket.Dialer{
			HandshakeTimeout: 5 * time.Second,
			Subprotocols:     []string{"rektor87.v1", "dedicated.v1", "vektorweb.v1"},
		}
		conn, _, err := dialer.DialContext(ctx, wsURL, http.Header{})
		if err != nil {
			time.Sleep(time.Duration(400+mrand.Intn(1200)) * time.Millisecond)
			continue
		}
		conn.SetReadLimit(NPCMaxReadBytes)
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		var ch NPCWireMsg
		if err := conn.ReadJSON(&ch); err != nil || ch.Type != "CHALLENGE" {
			_ = conn.Close()
			time.Sleep(1 * time.Second)
			continue
		}
		bot.mu.Lock()
		avHash := bot.avatarHash
		bot.mu.Unlock()

		powCounter := solveNPCPoW(ch.Nonce, kp.PubHex(), ch.PowBits)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		auth := NPCWireMsg{
			Type:         "AUTH",
			ProtoVersion: NPCProtoVersion,
			Capabilities: []string{"3d_glb", "props", "npc"},
			Nonce:        ch.Nonce,
			PowNonce:     powCounter,
			Timestamp:    ch.Timestamp,
			PubKey:       kp.PubHex(),
			Nick:         bot.nick,
			Signature:    kp.signChallenge(ch.Nonce, ch.Timestamp, hostDomain),
			AvatarHash:   avHash,
		}
		if err := conn.WriteJSON(auth); err != nil {
			_ = conn.Close()
			time.Sleep(1 * time.Second)
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
		conn.SetPingHandler(func(appData string) error {
			_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
			bot.writeMu.Lock()
			_ = conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(2*time.Second))
			bot.writeMu.Unlock()
			return nil
		})

		bot.mu.Lock()
		bot.conn = conn
		bot.mu.Unlock()
		log.Printf("NPC %s (%s) connected [mode=%s, avatar=%s]", bot.nick, kp.PubHex()[:12], bot.mode, avHash[:minInt(12, len(avHash))])
		bot.emitEvent(map[string]any{"event": "connected", "nick": bot.nick, "pubkey": kp.PubHex(), "mode": bot.mode})
		if strings.TrimSpace(cfg.Greeting) != "" {
			time.Sleep(200 * time.Millisecond)
			_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "global", Text: strings.TrimSpace(cfg.Greeting)})
		}

		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				break
			}
			_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
			var msg NPCWireMsg
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "STATE":
				pk := strings.ToLower(strings.TrimSpace(msg.PubKey))
				if len(msg.Pos) == 3 && pk != "" && pk != kp.PubHex() {
					bot.mu.Lock()
					bot.peers[pk] = PeerInfo{PubKey: pk, Nick: msg.Nick, Pos: msg.Pos, Yaw: msg.Yaw, LastSeen: time.Now()}
					bot.mu.Unlock()
				}
			case "PROP_SPAWN":
				pk := strings.ToLower(strings.TrimSpace(msg.PubKey))
				if pk != "" && pk != kp.PubHex() && len(msg.Pos) == 3 {
					bot.mu.Lock()
					d := math.Hypot(float64(msg.Pos[0]-bot.pos[0]), float64(msg.Pos[2]-bot.pos[2]))
					canReact := d <= 10.0 && len(bot.propReactLines) > 0 && time.Since(bot.lastPropReactAt) >= 20*time.Second
					var reactLine string
					if canReact {
						bot.lastPropReactAt = time.Now()
						reactLine = bot.propReactLines[mrand.Intn(len(bot.propReactLines))]
						dx := msg.Pos[0] - bot.pos[0]
						dz := msg.Pos[2] - bot.pos[2]
						if math.Hypot(float64(dx), float64(dz)) > 0.1 {
							bot.desiredYaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
						}
					}
					bot.mu.Unlock()
					if reactLine != "" {
						_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: reactLine})
					}
				}
			case "LEAVE":
				pk := strings.ToLower(strings.TrimSpace(msg.PubKey))
				bot.mu.Lock()
				var departLine string
				if lp, okP := bot.peers[pk]; okP && len(lp.Pos) == 3 && !strings.HasPrefix(lp.Nick, "[NPC]") {
					if math.Hypot(float64(lp.Pos[0]-bot.pos[0]), float64(lp.Pos[2]-bot.pos[2])) <= 12.0 && time.Since(bot.lastLeaveChatAt) >= 25*time.Second {
						bot.lastLeaveChatAt = time.Now()
						departLine = fmt.Sprintf("Safe travels, %s.", lp.Nick)
					}
				}
				delete(bot.peers, pk)
				delete(bot.chatHistory, pk)
				delete(bot.lingerSince, pk)
				bot.mu.Unlock()
				if departLine != "" {
					_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: departLine})
				}
			case "PROP_INTERACT":
				pk := strings.ToLower(strings.TrimSpace(msg.PubKey))
				if pk != "" && pk != kp.PubHex() {
					bot.mu.Lock()
					if p, ok := bot.peers[pk]; ok && len(p.Pos) == 3 {
						dx := p.Pos[0] - bot.pos[0]
						dz := p.Pos[2] - bot.pos[2]
						if math.Hypot(float64(dx), float64(dz)) <= 10.0 {
							bot.desiredYaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
						}
					}
					bot.mu.Unlock()
					bot.emitEvent(map[string]any{"event": "prop_interact", "from": msg.Nick, "pubkey": pk, "prop_id": msg.Data})
				}
			case "REQ_ASSET":
				if msg.PubKey != "" && msg.PubKey != kp.PubHex() && msg.Hash != "" {
					go bot.streamAssetChunks(msg.PubKey, msg.Hash)
				}
			case "TRADE_REQ", "TRADE_ACCEPT", "TRADE_READY":
				peerPub := strings.ToLower(strings.TrimSpace(msg.PubKey))
				if peerPub != "" && peerPub != kp.PubHex() {
					bot.mu.Lock()
					pr, hasTrade := bot.pendingTrades[peerPub]
					if hasTrade && msg.Type == "TRADE_ACCEPT" {
						delete(bot.pendingTrades, peerPub)
					}
					bot.mu.Unlock()
					if hasTrade {
						sig := kp.signTransfer(pr.Hash, peerPub)
						if msg.Type == "TRADE_REQ" {
							_ = bot.sendJSON(NPCWireMsg{
								Type:      "TRADE_OFFER",
								TargetPub: peerPub,
								TradeID:   msg.TradeID,
								Hash:      pr.Hash,
								PropHash:  pr.Hash,
								ItemName:  pr.Name,
								ItemType:  "prop",
								Nick:      pr.Name,
								Scale:     pr.Scale,
								Signature: sig,
							})
						}
						_ = bot.sendJSON(NPCWireMsg{
							Type:      "TRADE_ACCEPT",
							TargetPub: peerPub,
							TradeID:   msg.TradeID,
							Hash:      pr.Hash,
							PropHash:  pr.Hash,
							ItemName:  pr.Name,
							ItemType:  "prop",
							Nick:      pr.Name,
							Scale:     pr.Scale,
							Signature: sig,
						})
						go bot.streamAssetChunks(peerPub, pr.Hash)
					}
				}
			case "TRADE_DECLINE", "TRADE_CANCEL":
				peerPub := strings.ToLower(strings.TrimSpace(msg.PubKey))
				if peerPub != "" {
					bot.mu.Lock()
					delete(bot.pendingTrades, peerPub)
					bot.mu.Unlock()
				}
			case "CHAT":
				if msg.PubKey != "" && msg.PubKey != kp.PubHex() && strings.TrimSpace(msg.Text) != "" {
					if msg.Channel == "whisper" && strings.HasPrefix(msg.Text, npcTransferWhisperPrefix) {
						var xf NPCTransferWhisperPayload
						if json.Unmarshal([]byte(strings.TrimPrefix(msg.Text, npcTransferWhisperPrefix)), &xf) == nil {
							peerPub := strings.ToLower(strings.TrimSpace(msg.PubKey))
							switch strings.ToUpper(strings.TrimSpace(xf.Action)) {
							case "ACCEPT":
								bot.mu.Lock()
								pr, hasT := bot.pendingTrades[peerPub]
								if hasT {
									delete(bot.pendingTrades, peerPub)
								}
								bot.mu.Unlock()
								if hasT {
									go bot.streamAssetChunks(peerPub, pr.Hash)
								} else if isValidHex64NPC(xf.Hash) {
									go bot.streamAssetChunks(peerPub, xf.Hash)
								}
							case "DECLINE":
								bot.mu.Lock()
								delete(bot.pendingTrades, peerPub)
								bot.mu.Unlock()
							}
						}
						continue
					}
					if strings.HasPrefix(strings.TrimSpace(msg.Text), "* ") && !strings.HasPrefix(msg.Nick, "[NPC]") {
						emLow := strings.ToLower(strings.TrimSpace(msg.Text))
						if strings.Contains(emLow, "wave") || strings.Contains(emLow, "nod") || strings.Contains(emLow, "dance") {
							spKey := strings.ToLower(strings.TrimSpace(msg.PubKey))
							bot.mu.Lock()
							canWave := time.Since(bot.lastEmoteWaveAt[spKey]) >= 15*time.Second
							nearPlayer := false
							if p, okP := bot.peers[spKey]; okP && len(p.Pos) == 3 {
								nearPlayer = math.Hypot(float64(p.Pos[0]-bot.pos[0]), float64(p.Pos[2]-bot.pos[2])) <= 8.0
							}
							prevClip := bot.animClip
							if canWave && nearPlayer {
								bot.lastEmoteWaveAt[spKey] = time.Now()
								bot.animClip = 1
							}
							bot.mu.Unlock()
							if canWave && nearPlayer {
								_ = bot.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "* waves back."})
								go func(restClip int) {
									time.Sleep(2500 * time.Millisecond)
									bot.mu.Lock()
									if bot.animClip == 1 {
										bot.animClip = restClip
									}
									bot.mu.Unlock()
								}(prevClip)
								continue
							}
						}
					}
					if bot.handleChatCommand(msg.PubKey, msg.Nick, msg.Channel, msg.Text) {
						continue
					}
					bot.mu.Lock()
					near := bot.nearbyPeersLocked(15.0)
					curMode := bot.mode
					curPos := bot.pos
					curPersona := bot.persona
					bot.mu.Unlock()
					bot.emitEvent(map[string]any{
						"event":        "chat",
						"channel":      msg.Channel,
						"from":         msg.Nick,
						"pubkey":       msg.PubKey,
						"text":         msg.Text,
						"npc_mode":     curMode,
						"npc_pos":      []float32{curPos[0], curPos[1], curPos[2]},
						"nearby_peers": near,
					})
					isSpeakerNPC := strings.HasPrefix(msg.Nick, "[NPC]")
					allowTurn := !isSpeakerNPC
					if isSpeakerNPC && cfg.AllowNPCChat {
						bot.mu.Lock()
						if time.Since(bot.lastNPCReplyAt) >= 12*time.Second && bot.npcExchangeCount < 4 {
							bot.lastNPCReplyAt = time.Now()
							bot.npcExchangeCount++
							allowTurn = true
						}
						bot.mu.Unlock()
					} else if !isSpeakerNPC {
						bot.mu.Lock()
						bot.npcExchangeCount = 0
						bot.mu.Unlock()
					}
					if llamaEndpoint != "" && allowTurn {
						speakerKey := strings.ToLower(strings.TrimSpace(msg.PubKey))
						bot.mu.Lock()
						rateOK := time.Since(bot.lastPeerLLMAt[speakerKey]) >= bot.llmCooldown
						if rateOK {
							bot.lastPeerLLMAt[speakerKey] = time.Now()
						}
						bot.mu.Unlock()
						if !rateOK {
							continue
						}
						select {
						case llmSem <- struct{}{}:
							bot.mu.Lock()
							histSnap := append([]LlamaChatMessage(nil), bot.chatHistory[speakerKey]...)
							glitchAct := bot.isNightGlitchWindowLocked(time.Now())
							var propNames []string
							for pn := range bot.propsByName {
								propNames = append(propNames, pn)
							}
							bot.mu.Unlock()
							nearJSON, _ := json.Marshal(near)
							prompt := fmt.Sprintf("Channel=%s | Speaker=%s | Mode=%s | Glitch=%v | Props=[%s] | Nearby=%s | Message: %s",
								msg.Channel, msg.Nick, curMode, glitchAct, strings.Join(propNames, ","), string(nearJSON), msg.Text)
							go func(sKey, userText, p string, hist []LlamaChatMessage) {
								defer func() {
									_ = recover()
									<-llmSem
								}()
								act, err := queryLlamaAction(llamaClient, llamaEndpoint, cfg.LlamaModel, curPersona, hist, p)
								if err != nil {
									log.Printf("[llama] warning: %v", err)
									return
								}
								bot.mu.Lock()
								hList := append(bot.chatHistory[sKey], LlamaChatMessage{Role: "user", Content: userText})
								if strings.TrimSpace(act.Text) != "" {
									hList = append(hList, LlamaChatMessage{Role: "assistant", Content: strings.TrimSpace(act.Text)})
								}
								if len(hList) > 8 {
									hList = hList[len(hList)-8:]
								}
								bot.chatHistory[sKey] = hList
								if bot.memoryPath != "" {
									if mb, mErr := json.MarshalIndent(bot.chatHistory, "", "  "); mErr == nil {
										_ = os.WriteFile(bot.memoryPath+".tmp", mb, 0600)
										_ = os.Rename(bot.memoryPath+".tmp", bot.memoryPath)
									}
								}
								bot.mu.Unlock()
								bot.applyAction(act)
							}(speakerKey, msg.Text, prompt, histSnap)
						default:
						}
					}
				}
			}
		}

		bot.mu.Lock()
		bot.conn = nil
		bot.peers = make(map[string]PeerInfo)
		bot.mu.Unlock()
		if ctx.Err() == nil {
			time.Sleep(1 * time.Second)
		}
	}
}

func isValidHex64NPC(s string) bool {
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxIntNPC(a, b int) int {
	if a > b {
		return a
	}
	return b
}
