// Package udpnet implements the project's own UDP rendezvous, NAT hole
// punching and a KCP reliable-stream adapter. It deliberately does not use
// WebRTC, ICE, SDP or STUN.
package udpnet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"p2p-transfer/internal/protocol"
)

const (
	packetMagic   = "P2P1"
	headerSize    = 24 // magic(4) version(1) type(1) reserved(2) session(16)
	version       = 1
	typeRegister  = 1
	typeRegisterA = 2
	typePunchReq  = 3
	typePunchResp = 4
	typeData      = 5

	registerInterval = 10 * time.Second
	punchInterval    = 200 * time.Millisecond
)

// Socket owns one UDP socket shared by server registration, punching and KCP.
type Socket struct {
	conn *net.UDPConn
	log  *slog.Logger

	mu         sync.Mutex
	serverAddr *net.UDPAddr
	cookie     [16]byte
	hasCookie  bool
	session    *peerSession
	closed     bool

	done chan struct{}
}

// NewSocket binds an IPv4 UDP socket on an ephemeral local port.
func NewSocket(log *slog.Logger) (*Socket, error) {
	if log == nil {
		log = slog.Default()
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	s := &Socket{conn: conn, log: log, done: make(chan struct{})}
	go s.readLoop()
	go s.registerLoop()
	return s, nil
}

// Close closes the UDP socket and any active peer session.
func (s *Socket) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ps := s.session
	s.session = nil
	close(s.done)
	s.mu.Unlock()
	if ps != nil {
		ps.kcp.Close()
	}
	return s.conn.Close()
}

// Configure starts (or refreshes) server registration using a random cookie
// received over the authenticated control connection.
func (s *Socket) Configure(addr string, cookie []byte) error {
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return fmt.Errorf("resolve udp rendezvous address: %w", err)
	}
	if len(cookie) != 16 {
		return errors.New("udp cookie must be 16 bytes")
	}
	var c [16]byte
	copy(c[:], cookie)
	s.mu.Lock()
	s.serverAddr = ua
	s.cookie = c
	s.hasCookie = true
	s.mu.Unlock()
	s.sendRegister()
	return nil
}

// ClearServer stops NAT keepalive registrations.
func (s *Socket) ClearServer() {
	s.mu.Lock()
	s.serverAddr = nil
	s.hasCookie = false
	s.mu.Unlock()
}

// LocalCandidates returns local IPv4 unicast addresses with the socket's
// local port. Loopback is omitted; local tests receive the loopback address
// as the server-observed reflexive address instead.
func (s *Socket) LocalCandidates() []string {
	port := s.conn.LocalAddr().(*net.UDPAddr).Port
	var out []string
	seen := map[string]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			host := ip.To4().String() + ":" + strconv.Itoa(port)
			if !seen[host] {
				seen[host] = true
				out = append(out, host)
			}
		}
	}
	return out
}

func (s *Socket) localPort() int { return s.conn.LocalAddr().(*net.UDPAddr).Port }

func (s *Socket) registerLoop() {
	t := time.NewTicker(registerInterval)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.sendRegister()
		}
	}
}

func (s *Socket) sendRegister() {
	s.mu.Lock()
	addr := s.serverAddr
	cookie := s.cookie
	ok := s.hasCookie && !s.closed
	s.mu.Unlock()
	if !ok || addr == nil {
		return
	}
	pkt := makePacket(typeRegister, cookie, nil)
	_, _ = s.conn.WriteToUDP(pkt, addr)
}

func makePacket(typ byte, id [16]byte, payload []byte) []byte {
	p := make([]byte, headerSize+len(payload))
	copy(p[0:4], packetMagic)
	p[4] = version
	p[5] = typ
	binary.BigEndian.PutUint16(p[6:8], 0)
	copy(p[8:24], id[:])
	copy(p[24:], payload)
	return p
}

func parsePacket(p []byte) (typ byte, id [16]byte, payload []byte, ok bool) {
	if len(p) < headerSize || !bytes.Equal(p[0:4], []byte(packetMagic)) || p[4] != version {
		return 0, id, nil, false
	}
	copy(id[:], p[8:24])
	return p[5], id, p[headerSize:], true
}

func (s *Socket) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		typ, id, payload, ok := parsePacket(buf[:n])
		if !ok {
			continue
		}
		if typ == typeRegisterA {
			continue
		}
		s.mu.Lock()
		ps := s.session
		s.mu.Unlock()
		if ps == nil || ps.id != id {
			continue
		}
		switch typ {
		case typePunchReq:
			ps.onPunchReq(from, payload)
		case typePunchResp:
			ps.onPunchResp(from, payload)
		case typeData:
			if ps.accepts(from) {
				ps.inOnce.Do(func() {
					s.log.Debug("first KCP data packet received", "session", hex.EncodeToString(id[:]), "from", from.String(), "bytes", len(payload))
				})
				ps.kcp.input(payload)
			}
		}
	}
}

func (s *Socket) sendData(id [16]byte, payload []byte) error {
	s.mu.Lock()
	addr := s.peerAddrLocked(id)
	ps := s.session
	closed := s.closed
	s.mu.Unlock()
	if closed || addr == nil {
		return errors.New("no active peer route")
	}
	if ps != nil && ps.id == id {
		ps.outOnce.Do(func() {
			s.log.Debug("first KCP data packet sent", "session", hex.EncodeToString(id[:]), "to", addr.String(), "bytes", len(payload))
		})
	}
	_, err := s.conn.WriteToUDP(makePacket(typeData, id, payload), addr)
	return err
}

// peerAddrLocked returns the confirmed peer address, or the first candidate
// before confirmation. The caller must hold s.mu.
func (s *Socket) peerAddrLocked(id [16]byte) *net.UDPAddr {
	ps := s.session
	if ps == nil || ps.id != id {
		return nil
	}
	if a := ps.confirmedAddr(); a != nil {
		return a
	}
	return ps.firstCandidate()
}

// StartPunch creates a peer session, probes all candidates and blocks until a
// bidirectional path is confirmed or ctx is cancelled. The returned conn is a
// reliable, ordered KCP byte stream.
func (s *Socket) StartPunch(ctx context.Context, idBytes, punchKey []byte, candidates []string) (net.Conn, error) {
	if len(idBytes) != 16 || len(punchKey) != 32 {
		return nil, errors.New("invalid punch session or key")
	}
	var id [16]byte
	copy(id[:], idBytes)

	ps := &peerSession{
		id:     id,
		key:    append([]byte(nil), punchKey...),
		sock:   s,
		succ:   make(chan struct{}),
		stopCh: make(chan struct{}),
	}
	if _, err := rand.Read(ps.nonce[:]); err != nil {
		return nil, fmt.Errorf("generate punch nonce: %w", err)
	}
	ps.candMap = map[string]*net.UDPAddr{}
	for _, c := range candidates {
		ua, err := net.ResolveUDPAddr("udp4", c)
		if err != nil || ua == nil || ua.IP == nil || ua.IP.To4() == nil || ua.Port <= 0 || ua.Port > 65535 {
			continue
		}
		// The rendezvous peer must not be the server itself on an arbitrary
		// port; candidates are expected to be peer addresses.
		if ua.IP.IsUnspecified() {
			continue
		}
		ps.candMap[ua.String()] = ua
	}
	for _, ua := range ps.candMap {
		ps.candidates = append(ps.candidates, ua)
	}
	if len(ps.candidates) == 0 {
		return nil, errors.New("no usable peer UDP candidates")
	}

	kc := newKCPConn(id, func(data []byte) error {
		return s.sendData(id, data)
	})
	kc.onClose = func() { s.clearSession(ps) }
	ps.kcp = kc

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		kc.Close()
		return nil, errors.New("udp socket closed")
	}
	if s.session != nil {
		s.mu.Unlock()
		kc.Close()
		return nil, errors.New("another UDP peer session is active")
	}
	s.session = ps
	s.mu.Unlock()
	s.log.Debug("punch started", "session", hex.EncodeToString(id[:]), "candidates", ps.candidatesSnapshot())

	_ = s.sendPunchReq(ps)
	go ps.probeLoop()

	select {
	case <-ps.succ:
		s.log.Debug("punch successful", "session", hex.EncodeToString(id[:]))
		return kc, nil
	case <-ctx.Done():
		kc.Close()
		return nil, ctx.Err()
	case <-s.done:
		kc.Close()
		return nil, errors.New("udp socket closed")
	}
}

func (s *Socket) clearSession(ps *peerSession) {
	s.mu.Lock()
	if s.session == ps {
		s.session = nil
	}
	s.mu.Unlock()
	ps.stop()
}

func (s *Socket) sendPunchReq(ps *peerSession) error {
	payload := make([]byte, 16+32)
	copy(payload[:16], ps.nonce[:])
	copy(payload[16:], protocol.PunchMAC(ps.key, "req", ps.id[:], ps.nonce[:], nil))
	for _, ua := range ps.candidatesSnapshot() {
		_, _ = s.conn.WriteToUDP(makePacket(typePunchReq, ps.id, payload), ua)
	}
	return nil
}

// ---- per-job peer session ----

type peerSession struct {
	id       [16]byte
	key      []byte
	sock     *Socket
	kcp      *KCPConn
	succ     chan struct{}
	stopCh   chan struct{}
	stopOnce sync.Once
	inOnce   sync.Once
	outOnce  sync.Once

	nonce    [16]byte
	nonceSet bool

	mu         sync.RWMutex
	candidates []*net.UDPAddr
	candMap    map[string]*net.UDPAddr
	confirmed  *net.UDPAddr
}

func (ps *peerSession) probeLoop() {
	t := time.NewTicker(punchInterval)
	defer t.Stop()
	for {
		select {
		case <-ps.stopCh:
			return
		case <-ps.succ:
			return
		case <-t.C:
			_ = ps.sock.sendPunchReq(ps)
		}
	}
}

func (ps *peerSession) onPunchReq(from *net.UDPAddr, payload []byte) {
	if len(payload) != 16+32 {
		return
	}
	want := protocol.PunchMAC(ps.key, "req", ps.id[:], payload[:16], nil)
	if !hmac.Equal(want, payload[16:]) {
		return
	}
	body := make([]byte, 16+16+32)
	copy(body[:16], payload[:16])  // echo requester's nonce
	copy(body[16:32], ps.nonce[:]) // our nonce
	copy(body[32:], protocol.PunchMAC(ps.key, "resp", ps.id[:], body[:16], body[16:32]))
	// Before confirmation the responder may only know the requester by the
	// source address of this valid (HMAC-authenticated) probe.
	ps.addCandidate(from)
	_, _ = ps.sock.conn.WriteToUDP(makePacket(typePunchResp, ps.id, body), from)
}

func (ps *peerSession) onPunchResp(from *net.UDPAddr, payload []byte) {
	if len(payload) != 16+16+32 {
		return
	}
	echo, own, mac := payload[:16], payload[16:32], payload[32:]
	want := protocol.PunchMAC(ps.key, "resp", ps.id[:], echo, own)
	if !hmac.Equal(want, mac) {
		return
	}
	if !hmac.Equal(echo, ps.nonce[:]) {
		return
	}
	ps.addCandidate(from)
	ps.mu.Lock()
	first := ps.confirmed == nil
	ps.confirmed = from
	ps.mu.Unlock()
	if first {
		ps.sock.log.Debug("punch confirmed", "session", hex.EncodeToString(ps.id[:]), "peer", from.String())
	}
	ps.succeed()
}

func (ps *peerSession) succeed() {
	ps.stopOnce.Do(func() {
		close(ps.succ)
		close(ps.stopCh)
	})
}

func (ps *peerSession) stop() {
	ps.succeed()
}

func (ps *peerSession) addCandidate(ua *net.UDPAddr) {
	if ua == nil {
		return
	}
	ps.mu.Lock()
	if _, ok := ps.candMap[ua.String()]; !ok && len(ps.candMap) < 64 {
		cp := *ua
		ps.candMap[cp.String()] = &cp
		ps.candidates = append(ps.candidates, &cp)
	}
	ps.mu.Unlock()
}

func (ps *peerSession) candidatesSnapshot() []*net.UDPAddr {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return append([]*net.UDPAddr(nil), ps.candidates...)
}

func (ps *peerSession) firstCandidate() *net.UDPAddr {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	if len(ps.candidates) > 0 {
		return ps.candidates[0]
	}
	return nil
}

func (ps *peerSession) confirmedAddr() *net.UDPAddr {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.confirmed
}

func (ps *peerSession) accepts(from *net.UDPAddr) bool {
	if from == nil {
		return false
	}
	key := from.String()
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	// Punch confirmations are not guaranteed to pick the same candidate on
	// both sides (for example one side may confirm via loopback and the
	// other via a LAN address). Accept authenticated KCP data from any
	// candidate or the confirmed address.
	if ps.confirmed != nil && ps.confirmed.String() == key {
		return true
	}
	_, ok := ps.candMap[key]
	return ok
}

// ParseUDPCookie decodes the hex UDP cookie from auth_ok.
func ParseUDPCookie(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 16 {
		return nil, errors.New("invalid UDP cookie length")
	}
	return b, nil
}
