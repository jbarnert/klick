package discovery

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

var (
	idA = strings.Repeat("a", 64)
	idB = strings.Repeat("b", 64)
)

func hello(id, name string, port int, reply bool) []byte {
	b, _ := json.Marshal(packet{V: 1, Type: "hello", ID: id, Name: name, OS: "linux", Port: port, Reply: reply})
	return b
}

func TestRegistry(t *testing.T) {
	changes := 0
	s := New(Self{ID: idA, Name: "me", TCPPort: 1}, 0, func() { changes++ })
	src := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 20), Port: DefaultPort}
	now := time.Now()

	if !s.handle(hello(idB, "Bob\x00\x1b[31m", 5000, false), src, now) {
		t.Fatal("new peer should trigger a reply")
	}
	if s.handle(hello(idB, "Bob", 5000, false), src, now) {
		t.Fatal("known peer must not trigger a reply")
	}
	p, ok := s.Lookup(idB)
	if !ok || p.Addr != "192.168.1.20" || p.Port != 5000 || strings.ContainsAny(p.Name, "\x00\x1b") {
		t.Fatalf("unexpected peer: %+v", p)
	}

	// Self, garbage, bad ids, bad ports and IPv6 sources are ignored.
	s.handle(hello(idA, "me", 1, false), src, now)
	s.handle([]byte("not json"), src, now)
	s.handle(hello("zz", "x", 1, false), src, now)
	s.handle(hello(strings.Repeat("c", 64), "x", 0, false), src, now)
	s.handle(hello(strings.Repeat("d", 64), "x", 1, false), &net.UDPAddr{IP: net.ParseIP("fe80::1")}, now)
	if len(s.Peers()) != 1 {
		t.Fatalf("expected 1 peer, got %d", len(s.Peers()))
	}

	// A "bye" from a different address must not remove the peer.
	bye, _ := json.Marshal(packet{V: 1, Type: "bye", ID: idB})
	s.handle(bye, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 66)}, now)
	if len(s.Peers()) != 1 {
		t.Fatal("spoofed bye removed the peer")
	}
	s.handle(bye, src, now)
	if len(s.Peers()) != 0 {
		t.Fatal("bye from the owner should remove the peer")
	}

	s.handle(hello(idB, "Bob", 5000, false), src, now)
	s.expire(now.Add(peerTTL + time.Second))
	if len(s.Peers()) != 0 {
		t.Fatal("peer should have expired")
	}
	if changes == 0 {
		t.Fatal("onChange never fired")
	}
}
