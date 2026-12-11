// Package discovery advertises this device on the local network via UDP
// broadcast and keeps a registry of the other devices it hears.
//
// Advertisements are NOT trusted: they only tell us where to connect and
// which certificate fingerprint to expect. Authenticity is enforced later by
// the TLS handshake (see package identity).
package discovery

import (
	"context"
	"encoding/json"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// DefaultPort is used for UDP discovery (and, by default, TCP transfers).
	DefaultPort = 47900

	protoVersion     = 1
	announceInterval = 3 * time.Second
	peerTTL          = 10 * time.Second
	maxPacket        = 1024
	maxPeers         = 512
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Self describes this device in outgoing advertisements.
type Self struct {
	ID      string // certificate fingerprint
	Name    string
	OS      string
	TCPPort int
}

// Peer is another device found on the network.
type Peer struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	OS       string    `json:"os"`
	Addr     string    `json:"addr"`
	Port     int       `json:"port"`
	LastSeen time.Time `json:"-"`
}

type packet struct {
	V     int    `json:"v"`
	Type  string `json:"t"` // "hello" or "bye"
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	OS    string `json:"os,omitempty"`
	Port  int    `json:"port,omitempty"`
	Reply bool   `json:"reply,omitempty"` // answer to a hello; must not be answered again
}

// Service runs discovery. Create it with New and start it with Run.
type Service struct {
	self     Self
	udpPort  int
	onChange func()

	mu    sync.RWMutex
	peers map[string]Peer
}

// New creates a discovery service. onChange (may be nil) is called whenever
// the visible set of peers changes; it must not block.
func New(self Self, udpPort int, onChange func()) *Service {
	self.Name = cleanLabel(self.Name, 64)
	self.OS = cleanLabel(self.OS, 16)
	if onChange == nil {
		onChange = func() {}
	}
	return &Service{self: self, udpPort: udpPort, onChange: onChange, peers: map[string]Peer{}}
}

// Peers returns a snapshot of known peers sorted by name.
func (s *Service) Peers() []Peer {
	s.mu.RLock()
	out := make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, p)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Lookup returns the peer with the given ID.
func (s *Service) Lookup(id string) (Peer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.peers[id]
	return p, ok
}

// Run listens and advertises until ctx is cancelled.
func (s *Service) Run(ctx context.Context) error {
	lc := net.ListenConfig{Control: reuseControl}
	pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort("", itoa(s.udpPort)))
	if err != nil {
		return err
	}
	conn := pc.(*net.UDPConn)
	defer conn.Close()

	go s.readLoop(conn)

	s.broadcast(packet{Type: "hello"})
	announce := time.NewTicker(announceInterval)
	expire := time.NewTicker(time.Second)
	defer announce.Stop()
	defer expire.Stop()
	for {
		select {
		case <-ctx.Done():
			s.broadcast(packet{Type: "bye"})
			return nil
		case <-announce.C:
			s.broadcast(packet{Type: "hello"})
		case <-expire.C:
			s.expire(time.Now())
		}
	}
}

func (s *Service) readLoop(conn *net.UDPConn) {
	buf := make([]byte, maxPacket+1)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			return // socket closed
		}
		if s.handle(buf[:n], src, time.Now()) {
			s.sendTo(src, packet{Type: "hello", Reply: true})
		}
	}
}

// handle processes one datagram and reports whether the sender is new and
// should receive a direct reply (so both sides discover each other at once).
func (s *Service) handle(data []byte, src *net.UDPAddr, now time.Time) bool {
	if len(data) > maxPacket || src == nil {
		return false
	}
	var p packet
	if json.Unmarshal(data, &p) != nil || p.V != protoVersion {
		return false
	}
	if !idPattern.MatchString(p.ID) || p.ID == s.self.ID {
		return false
	}
	ip := src.IP.To4()
	if ip == nil || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	addr := ip.String()

	switch p.Type {
	case "bye":
		s.mu.Lock()
		old, ok := s.peers[p.ID]
		if ok && old.Addr == addr { // only the real owner of the address may leave
			delete(s.peers, p.ID)
		} else {
			ok = false
		}
		s.mu.Unlock()
		if ok {
			s.onChange()
		}
	case "hello":
		if p.Port < 1 || p.Port > 65535 {
			return false
		}
		peer := Peer{ID: p.ID, Name: cleanLabel(p.Name, 64), OS: cleanLabel(p.OS, 16), Addr: addr, Port: p.Port, LastSeen: now}
		s.mu.Lock()
		old, existed := s.peers[p.ID]
		if !existed && len(s.peers) >= maxPeers {
			s.mu.Unlock()
			return false
		}
		s.peers[p.ID] = peer
		s.mu.Unlock()
		if !existed || old.Name != peer.Name || old.OS != peer.OS || old.Addr != peer.Addr || old.Port != peer.Port {
			s.onChange()
		}
		return !existed && !p.Reply
	}
	return false
}

func (s *Service) expire(now time.Time) {
	changed := false
	s.mu.Lock()
	for id, p := range s.peers {
		if now.Sub(p.LastSeen) > peerTTL {
			delete(s.peers, id)
			changed = true
		}
	}
	s.mu.Unlock()
	if changed {
		s.onChange()
	}
}

func (s *Service) encode(p packet) []byte {
	p.V = protoVersion
	p.ID = s.self.ID
	if p.Type == "hello" {
		p.Name, p.OS, p.Port = s.self.Name, s.self.OS, s.self.TCPPort
	}
	b, _ := json.Marshal(p)
	return b
}

// broadcast sends p to the directed broadcast address of every IPv4 interface.
func (s *Service) broadcast(p packet) {
	data := s.encode(p)
	for _, a := range broadcastTargets() {
		c, err := net.DialUDP("udp4", &net.UDPAddr{IP: a.local}, &net.UDPAddr{IP: a.bcast, Port: s.udpPort})
		if err != nil {
			continue
		}
		_, _ = c.Write(data)
		_ = c.Close()
	}
}

func (s *Service) sendTo(dst *net.UDPAddr, p packet) {
	c, err := net.DialUDP("udp4", nil, dst)
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = c.Write(s.encode(p))
}

type target struct{ local, bcast net.IP }

func broadcastTargets() []target {
	var out []target
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagBroadcast == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP.To4()
			if ip == nil || len(ipn.Mask) != net.IPv4len {
				continue
			}
			b := make(net.IP, 4)
			for i := range b {
				b[i] = ip[i] | ^ipn.Mask[i]
			}
			out = append(out, target{local: ip, bcast: b})
		}
	}
	return out
}

// cleanLabel strips control characters and bounds the length of strings that
// come from the network before they are ever displayed.
func cleanLabel(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	if s == "" {
		return "Unknown"
	}
	return s
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}
