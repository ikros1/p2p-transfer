package udpnet

import (
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"p2p-transfer/internal/protocol"
)

func testUDPNode(t *testing.T) *Socket {
	t.Helper()
	s, err := NewSocket(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func testPeerSession(s *Socket, id [16]byte, key []byte, idle time.Duration) (*peerSession, *KCPConn) {
	ps := &peerSession{
		id:        id,
		key:       key,
		sock:      s,
		succ:      make(chan struct{}),
		stopCh:    make(chan struct{}),
		keepalive: time.Second,
		idle:      idle,
		candMap:   map[string]*net.UDPAddr{},
	}
	ps.lastInbound.Store(time.Now().UnixNano())
	kc := newKCPConn(id, func([]byte) error { return nil })
	kc.onClose = func() { s.clearSession(ps) }
	ps.kcp = kc
	s.mu.Lock()
	s.session = ps
	s.mu.Unlock()
	return ps, kc
}

func TestKeepaliveLearnsNewAuthenticatedSource(t *testing.T) {
	s := testUDPNode(t)
	var id [16]byte
	copy(id[:], []byte("session-id-12345"))
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	ps, _ := testPeerSession(s, id, key, time.Minute)

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.conn.LocalAddr().(*net.UDPAddr).Port}

	// Unauthenticated traffic from a new address must not become a route.
	badSeq := make([]byte, 8)
	binary.BigEndian.PutUint64(badSeq, 1)
	bad := append(append([]byte(nil), badSeq...), make([]byte, 32)...)
	if _, err := peer.WriteToUDP(makePacket(typeKeepalive, id, bad), target); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if ps.accepts(peer.LocalAddr().(*net.UDPAddr)) {
		t.Fatal("unauthenticated source was accepted")
	}

	seq := make([]byte, 8)
	binary.BigEndian.PutUint64(seq, uint64(time.Now().UnixNano()))
	mac := protocol.PunchMAC(key, "keep", id[:], seq, nil)
	payload := append(append([]byte(nil), seq...), mac...)
	if _, err := peer.WriteToUDP(makePacket(typeKeepalive, id, payload), target); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, from, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no keepalive ack: %v", err)
	}
	typ, gotID, gotPayload, ok := parsePacket(buf[:n])
	if !ok || typ != typeKeepaliveAck || gotID != id {
		t.Fatalf("unexpected ack packet: ok=%v type=%d id=%x", ok, typ, gotID)
	}
	if len(gotPayload) != 16+32 {
		t.Fatalf("unexpected ack payload length %d", len(gotPayload))
	}
	wantAck := protocol.PunchMAC(key, "keepack", id[:], gotPayload[:8], gotPayload[8:16])
	if string(wantAck) != string(gotPayload[16:]) {
		t.Fatal("ack MAC mismatch")
	}
	_ = from
	if !ps.accepts(peer.LocalAddr().(*net.UDPAddr)) {
		t.Fatal("authenticated new source was not learned")
	}
	ps.mu.RLock()
	confirmed := ps.confirmed.String()
	ps.mu.RUnlock()
	if confirmed != peer.LocalAddr().String() {
		t.Fatalf("confirmed=%q, want %q", confirmed, peer.LocalAddr().String())
	}
}

func TestPeerIdleWatchdogFailsKCP(t *testing.T) {
	s := testUDPNode(t)
	var id [16]byte
	copy(id[:], []byte("idle-session-123"))
	key := make([]byte, 32)
	ps, kc := testPeerSession(s, id, key, 100*time.Millisecond)
	ps.lastInbound.Store(0) // months in the past
	go ps.idleWatch()

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, err := kc.Read(buf)
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrPeerIdle) {
			t.Fatalf("expected ErrPeerIdle, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle watchdog did not fail the KCP stream")
	}
}
