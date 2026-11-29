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

// --- Wire Protocol & Agent Action Types ---

type NPCWireMsg struct {
	Type         string    `json:"type"`
	ProtoVersion int       `json:"proto_version,omitempty"`
	Capabilities []string  `json:"capabilities,omitempty"`
	Nonce        string    `json:"nonce,omitempty"`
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

// AgentAction represents one JSON line command read from stdin (e.g., from an LLM bridge).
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

// --- Ed25519 Identity & GLB Validation ---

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

// --- NPC Bot State & Behaviors ---

type PeerInfo struct {
	PubKey string    `json:"pubkey"`
	Nick   string    `json:"nick"`
	Pos    []float32 `json:"pos"`
	Yaw    float32   `json:"yaw"`
}

type NPCPropConfig struct {
	Name          string  `json:"name"`
	Path          string  `json:"path"`
	Scale         float64 `json:"scale,omitempty"`
	CooldownSec   int     `json:"cooldown_sec,omitempty"`
	OncePerPlayer bool    `json:"once_per_player,omitempty"`
}

type LoadedProp struct {
	Name          string
	Hash          string
	Data          []byte
	Scale         float32
	Cooldown      time.Duration
	OncePerPlayer bool
}

type NPCBot struct {
	mu            sync.Mutex
	conn          *websocket.Conn
	writeMu       sync.Mutex
	nick          string
	ownerPubKey   string
	mode          string // "stationary" or "wander"
	homePos       [3]float32
	wanderRadius  float32
	nextWanderAt  time.Time
	followPub     string
	avatarHash    string
	avatarBytes   []byte
	avatarScale   float32
	pos           [3]float32
	targetPos     [3]float32
	hasTarget     bool
	yaw           float32
	animClip      int
	peers         map[string]PeerInfo
	propsByName   map[string]LoadedProp
	assetsByHash  map[string][]byte
	kp            *NPCKeypair
	propLastGive  map[string]map[string]time.Time
	pendingTrades map[string]LoadedProp
	streamSem     chan struct{}
	outEventsCh   chan map[string]any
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

func (b *NPCBot) registerPropCatalog(items []NPCPropConfig, propsDir string) {
	byName := make(map[string]LoadedProp)
	byHash := make(map[string][]byte)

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
	b.pendingTrades[reqPub] = pr
	var sig string
	if b.kp != nil {
		sig = b.kp.signTransfer(pr.Hash, reqPub)
	}
	b.mu.Unlock()

	tradeID := fmt.Sprintf("npc_%d", now.UnixNano())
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

	b.mu.Lock()
	owner := strings.TrimSpace(b.ownerPubKey)
	curPosY := b.pos[1]
	var ownerPos []float32
	if owner != "" && strings.EqualFold(senderPub, owner) {
		if p, ok := b.peers[senderPub]; ok && len(p.Pos) == 3 {
			ownerPos = []float32{p.Pos[0], p.Pos[1], p.Pos[2]}
		}
	}
	isOwner := owner != "" && strings.EqualFold(senderPub, owner)
	b.mu.Unlock()

	if isOwner {
		switch {
		case low == "come" || low == "here":
			b.mu.Lock()
			b.followPub = senderPub
			if len(ownerPos) == 3 {
				b.targetPos = [3]float32{ownerPos[0], ownerPos[1], ownerPos[2]}
				b.hasTarget = true
			}
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "On my way."})
			return true
		case low == "follow" || low == "follow me":
			b.mu.Lock()
			b.followPub = senderPub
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
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Holding position here."})
			return true
		case low == "wander" || low == "roam":
			b.mu.Lock()
			b.mode = "wander"
			b.followPub = ""
			b.homePos = b.pos
			b.nextWanderAt = time.Now()
			b.mu.Unlock()
			_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: "Wandering around this spot."})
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
					ny = float64(curPosY)
					ok = (err1 == nil && err2 == nil)
				}
				if ok {
					x32 := sanitizeF32(float32(nx), 0)
					y32 := sanitizeF32(float32(ny), 2)
					z32 := sanitizeF32(float32(nz), 0)
					b.mu.Lock()
					b.mode = "stationary"
					b.followPub = ""
					b.homePos = [3]float32{x32, y32, z32}
					b.targetPos = [3]float32{x32, y32, z32}
					b.hasTarget = true
					b.mu.Unlock()
					_ = b.sendJSON(NPCWireMsg{Type: "CHAT", Channel: "proximity", Text: fmt.Sprintf("Heading to (%.1f, %.1f, %.1f).", x32, y32, z32)})
					return true
				}
			}
		}
	}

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
	case "set_mode":
		m := strings.ToLower(strings.TrimSpace(act.Mode))
		if m == "stationary" || m == "wander" {
			b.mu.Lock()
			b.mode = m
			b.followPub = ""
			if m == "stationary" {
				b.targetPos = b.homePos
				b.hasTarget = true
			} else {
				b.nextWanderAt = time.Now()
			}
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
			b.yaw = float32(math.Atan2(dx, dz) * (180.0 / math.Pi))
		}
		b.mu.Unlock()
	case "set_anim":
		b.mu.Lock()
		b.animClip = act.Clip
		b.mu.Unlock()
	}
}

// --- llama.cpp OpenAI-Compatible Client ---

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

func queryLlamaAction(client *http.Client, endpoint, model, persona, prompt string) (AgentAction, error) {
	sysPrompt := persona + "\n" +
		"Respond with ONLY ONE valid JSON action on a single line (no markdown fences). Valid actions:\n" +
		`{"type":"say","channel":"global","text":"Hello traveler!"}` + "\n" +
		`{"type":"say","channel":"proximity","text":"Step closer!"}` + "\n" +
		`{"type":"follow","target":"PlayerNick"}` + "\n" +
		`{"type":"set_mode","mode":"stationary"}` + "\n" +
		`{"type":"set_mode","mode":"wander"}` + "\n" +
		`{"type":"move_rel","dx":2.0,"dy":0,"dz":-1.5}`

	reqBody := LlamaChatRequest{
		Model:       model,
		Temperature: 0.5,
		MaxTokens:   140,
		Messages: []LlamaChatMessage{
			{Role: "system", Content: sysPrompt},
			{Role: "user", Content: prompt},
		},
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

// --- Configuration & Loops ---

type NPCConfig struct {
	Server       string          `json:"server"`
	Nick         string          `json:"nick"`
	Profile      string          `json:"profile"`
	OwnerPubKey  string          `json:"owner_pubkey,omitempty"`
	Mode         string          `json:"mode"`
	Avatar       string          `json:"avatar"`
	Scale        float64         `json:"scale"`
	X            float64         `json:"x"`
	Y            float64         `json:"y"`
	Z            float64         `json:"z"`
	Yaw          float64         `json:"yaw"`
	Radius       float64         `json:"radius"`
	Speed        float64         `json:"speed"`
	Llama        string          `json:"llama"`
	LlamaModel   string          `json:"llama_model"`
	Persona      string          `json:"persona"`
	AllowNPCChat bool            `json:"allow_npc_chat"`
	Greeting     string          `json:"greeting,omitempty"`
	PropsDir     string          `json:"props_dir,omitempty"`
	Props        []NPCPropConfig `json:"props,omitempty"`
}

func defaultNPCConfig() NPCConfig {
	return NPCConfig{
		Server:       "127.0.0.1:7777",
		Nick:         "[NPC] GuideBot",
		Profile:      "npc1",
		OwnerPubKey:  "",
		Mode:         "stationary",
		Avatar:       "",
		Scale:        1.0,
		X:            0.0,
		Y:            1.65,
		Z:            8.0,
		Yaw:          0.0,
		Radius:       6.0,
		Speed:        3.5,
		Llama:        "http://127.0.0.1:8080",
		LlamaModel:   "local",
		Persona:      "You are a helpful retro-futuristic plaza guide in rektor87.",
		AllowNPCChat: false,
		Greeting:     "",
		PropsDir:     "./props",
		Props:        nil,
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
	return os.WriteFile(path, b, 0644)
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

func normalizeWSAddr(raw string) (string, string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "ws://")
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimSuffix(s, "/world.toml")
	s = strings.TrimRight(s, "/")
	if s == "" {
		s = "127.0.0.1:7777"
	}
	if !strings.Contains(s, ":") {
		s += ":7777"
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		host = h
	}
	return "ws://" + s + "/", host
}

func (b *NPCBot) runBehaviorLoop(ctx context.Context, speed float32) {
	rng := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	last := time.Now()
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
			b.mu.Lock()
			if b.followPub != "" {
				if fp, ok := b.peers[b.followPub]; ok && len(fp.Pos) == 3 {
					dx := fp.Pos[0] - b.pos[0]
					dz := fp.Pos[2] - b.pos[2]
					dist := float32(math.Hypot(float64(dx), float64(dz)))
					if dist > 2.2 {
						b.targetPos = [3]float32{fp.Pos[0] - (dx/dist)*2.0, fp.Pos[1], fp.Pos[2] - (dz/dist)*2.0}
						b.hasTarget = true
					} else {
						b.hasTarget = false
						b.animClip = 0
						if dist > 0.05 {
							b.yaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
						}
					}
				} else {
					b.followPub = ""
					b.hasTarget = false
					b.animClip = 0
				}
			} else if b.mode == "wander" && !b.hasTarget && now.After(b.nextWanderAt) {
				ang := rng.Float64() * 2.0 * math.Pi
				r := math.Sqrt(rng.Float64()) * float64(b.wanderRadius)
				b.targetPos = [3]float32{
					b.homePos[0] + float32(math.Cos(ang)*r),
					b.homePos[1],
					b.homePos[2] + float32(math.Sin(ang)*r),
				}
				b.hasTarget = true
				b.nextWanderAt = now.Add(time.Duration(3+rng.Intn(6)) * time.Second)
			} else if b.mode == "stationary" && !b.hasTarget {
				bestD := float32(10.0)
				for _, p := range b.peers {
					if len(p.Pos) != 3 {
						continue
					}
					dx := p.Pos[0] - b.pos[0]
					dz := p.Pos[2] - b.pos[2]
					d := float32(math.Hypot(float64(dx), float64(dz)))
					if d > 0.05 && d < bestD {
						bestD = d
						b.yaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
					}
				}
			}

			if b.hasTarget {
				dx := b.targetPos[0] - b.pos[0]
				dy := b.targetPos[1] - b.pos[1]
				dz := b.targetPos[2] - b.pos[2]
				dist := float32(math.Sqrt(float64(dx*dx + dy*dy + dz*dz)))
				step := speed * dt
				if dist <= step || dist < 0.05 {
					b.pos = b.targetPos
					b.hasTarget = false
					b.animClip = 0
				} else {
					b.pos[0] += (dx / dist) * step
					b.pos[1] += (dy / dist) * step
					b.pos[2] += (dz / dist) * step
					if math.Hypot(float64(dx), float64(dz)) > 0.001 {
						b.yaw = float32(math.Atan2(float64(dx), float64(dz)) * (180.0 / math.Pi))
					}
					b.animClip = 1
				}
			}

			msg := NPCWireMsg{
				Type:       "STATE",
				Nick:       b.nick,
				AvatarHash: b.avatarHash,
				Pos:        []float32{b.pos[0], b.pos[1], b.pos[2]},
				Yaw:        b.yaw,
				AnimClip:   b.animClip,
				Scale:      b.avatarScale,
			}
			b.mu.Unlock()
			_ = b.sendJSON(msg)
		}
	}
}

func main() {
	cfg := defaultNPCConfig()
	configFlag := flag.String("config", "", "Path to JSON config file (auto-loads ./npc.json if present)")
	initConfigFlag := flag.String("init-config", "", "Write a starter JSON config file to this path and exit")
	serverFlag := flag.String("server", cfg.Server, "rektor87 server host:port")
	nickFlag := flag.String("nick", cfg.Nick, "NPC display name")
	profileFlag := flag.String("profile", cfg.Profile, "Profile folder suffix (~/.rektor87-npc-<profile>)")
	modeFlag := flag.String("mode", cfg.Mode, "Behavior mode: stationary | wander")
	avatarFlag := flag.String("avatar", cfg.Avatar, "Path to local .glb avatar file to equip and stream to players")
	avatarScaleFlag := flag.Float64("scale", cfg.Scale, "Avatar scale multiplier (0.25 to 4.0)")
	spawnX := flag.Float64("x", cfg.X, "Home/spawn X coordinate")
	spawnY := flag.Float64("y", cfg.Y, "Home/spawn Y coordinate")
	spawnZ := flag.Float64("z", cfg.Z, "Home/spawn Z coordinate")
	yawFlag := flag.Float64("yaw", cfg.Yaw, "Initial facing yaw in degrees")
	radiusFlag := flag.Float64("radius", cfg.Radius, "Wander radius around home (x, y, z) when -mode wander")
	speedFlag := flag.Float64("speed", cfg.Speed, "Movement speed in units/sec")
	llamaFlag := flag.String("llama", "", "Optional llama.cpp server URL (e.g. http://127.0.0.1:8080) for built-in AI chat & actions")
	llamaModelFlag := flag.String("llama-model", cfg.LlamaModel, "Model name passed to llama-server")
	personaFlag := flag.String("persona", cfg.Persona, "System persona prompt when -llama is enabled")
	allowNPCChatFlag := flag.Bool("allow-npc-chat", cfg.AllowNPCChat, "Allow replying to other [NPC] speakers when -llama is enabled")
	greetingFlag := flag.String("greeting", cfg.Greeting, "Optional chat line spoken automatically when connecting")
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
		case "speed":
			cfg.Speed = *speedFlag
		case "llama":
			cfg.Llama = *llamaFlag
		case "llama-model":
			cfg.LlamaModel = *llamaModelFlag
		case "persona":
			cfg.Persona = *personaFlag
		case "allow-npc-chat":
			cfg.AllowNPCChat = *allowNPCChatFlag
		case "greeting":
			cfg.Greeting = *greetingFlag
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

	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "stationary" && mode != "wander" {
		log.Fatalf("invalid mode %q (expected stationary or wander)", cfg.Mode)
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
	llamaClient := &http.Client{Timeout: 25 * time.Second}
	llmSem := make(chan struct{}, 2)
	if llamaEndpoint != "" {
		log.Printf("Built-in llama.cpp agent enabled -> %s (model=%s)", llamaEndpoint, cfg.LlamaModel)
	}

	homePos := [3]float32{
		sanitizeF32(float32(cfg.X), 0),
		sanitizeF32(float32(cfg.Y), 1.65),
		sanitizeF32(float32(cfg.Z), 8),
	}
	bot := &NPCBot{
		nick:          cfg.Nick,
		ownerPubKey:   strings.TrimSpace(cfg.OwnerPubKey),
		mode:          mode,
		homePos:       homePos,
		wanderRadius:  sanitizeF32(float32(cfg.Radius), 6.0),
		nextWanderAt:  time.Now().Add(2 * time.Second),
		avatarHash:    "none",
		avatarScale:   clampNPCScale(cfg.Scale),
		pos:           homePos,
		yaw:           sanitizeF32(float32(cfg.Yaw), 0),
		animClip:      0,
		peers:         make(map[string]PeerInfo),
		kp:            kp,
		propsByName:   make(map[string]LoadedProp),
		assetsByHash:  make(map[string][]byte),
		propLastGive:  make(map[string]map[string]time.Time),
		pendingTrades: make(map[string]LoadedProp),
		streamSem:     make(chan struct{}, 4),
		outEventsCh:   make(chan map[string]any, 64),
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
	log.Printf("NPC identity pubkey: %s | Prop catalog ready: %d prop(s) loaded", kp.PubHex(), pCount)

	go func() {
		enc := json.NewEncoder(os.Stdout)
		for ev := range bot.outEventsCh {
			_ = enc.Encode(ev)
		}
	}()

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
				log.Printf("bad action JSON: %v", err)
				continue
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

	go bot.runBehaviorLoop(ctx, float32(cfg.Speed))

	for ctx.Err() == nil {
		dialer := websocket.Dialer{
			HandshakeTimeout: 5 * time.Second,
			Subprotocols:     []string{"rektor87.v1", "dedicated.v1", "vektorweb.v1"},
		}
		conn, _, err := dialer.DialContext(ctx, wsURL, http.Header{})
		if err != nil {
			time.Sleep(1 * time.Second)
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

		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		auth := NPCWireMsg{
			Type:         "AUTH",
			ProtoVersion: NPCProtoVersion,
			Capabilities: []string{"3d_glb", "props"},
			Nonce:        ch.Nonce,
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
				if len(msg.Pos) == 3 && msg.PubKey != "" && !strings.EqualFold(msg.PubKey, kp.PubHex()) {
					bot.mu.Lock()
					bot.peers[msg.PubKey] = PeerInfo{PubKey: msg.PubKey, Nick: msg.Nick, Pos: msg.Pos, Yaw: msg.Yaw}
					bot.mu.Unlock()
				}
			case "LEAVE":
				bot.mu.Lock()
				delete(bot.peers, msg.PubKey)
				bot.mu.Unlock()
			case "REQ_ASSET":
				if msg.PubKey != "" && !strings.EqualFold(msg.PubKey, kp.PubHex()) && msg.Hash != "" {
					go bot.streamAssetChunks(msg.PubKey, msg.Hash)
				}
			case "TRADE_REQ", "TRADE_ACCEPT", "TRADE_READY":
				peerPub := strings.ToLower(strings.TrimSpace(msg.PubKey))
				if peerPub != "" && !strings.EqualFold(peerPub, kp.PubHex()) {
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
				if msg.PubKey != "" && !strings.EqualFold(msg.PubKey, kp.PubHex()) && strings.TrimSpace(msg.Text) != "" {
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
					if bot.handleChatCommand(msg.PubKey, msg.Nick, msg.Channel, msg.Text) {
						continue
					}
					bot.mu.Lock()
					near := bot.nearbyPeersLocked(15.0)
					curMode := bot.mode
					curPos := bot.pos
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
					if llamaEndpoint != "" && (cfg.AllowNPCChat || !strings.HasPrefix(msg.Nick, "[NPC]")) {
						select {
						case llmSem <- struct{}{}:
							nearJSON, _ := json.Marshal(near)
							prompt := fmt.Sprintf("Channel=%s | Speaker=%s | Mode=%s | Nearby=%s | Message: %s",
								msg.Channel, msg.Nick, curMode, string(nearJSON), msg.Text)
							go func(p string) {
								defer func() {
									_ = recover()
									<-llmSem
								}()
								act, err := queryLlamaAction(llamaClient, llamaEndpoint, cfg.LlamaModel, cfg.Persona, p)
								if err != nil {
									log.Printf("[llama] warning: %v", err)
									return
								}
								bot.applyAction(act)
							}(prompt)
						default:
						}
					}
				}
			}
		}

		bot.mu.Lock()
		bot.conn = nil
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
