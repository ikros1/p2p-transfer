// Package server implements the public coordination server: password
// challenge-response, the two fixed client slots, control forwarding, UDP
// rendezvous and the WebSocket relay.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"p2p-transfer/internal/certmgr"
	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

const (
	authTimeout      = 15 * time.Second
	writeWait        = 10 * time.Second
	pongWait         = 90 * time.Second
	pingPeriod       = 25 * time.Second
	maxControlMsg    = 8 << 20
	relayPairTimeout = 30 * time.Second
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

type p2pPrep struct {
	jobID      string
	candidates []string
}

type Server struct {
	cfg *config.Server
	log *slog.Logger

	mu        sync.Mutex
	sessions  map[protocol.Role]*agentSession
	cookies   map[[16]byte]*agentSession
	p2p       map[protocol.Role]*p2pPrep
	udpConn   *net.UDPConn
	relayMgr  *relayManager
	httpSrv   *http.Server
	listener  net.Listener
	httpAddr  string
	udpPort   int
	closed    bool
	done      chan struct{}
	closeOnce sync.Once

	certMgr    *certmgr.Manager
	certCancel context.CancelFunc
}

// New creates a server from a validated config.
func New(cfg *config.Server, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		cfg:      cfg,
		log:      log,
		sessions: map[protocol.Role]*agentSession{},
		cookies:  map[[16]byte]*agentSession{},
		p2p:      map[protocol.Role]*p2pPrep{},
		relayMgr: newRelayManager(),
		done:     make(chan struct{}),
	}
}

// Start binds TCP (optionally TLS) and UDP listeners and begins serving.
func (s *Server) Start() error {
	if s.cfg.UDPListen != "" && s.cfg.UDPListen != "off" {
		ua, err := net.ResolveUDPAddr("udp4", s.cfg.UDPListen)
		if err != nil {
			return fmt.Errorf("resolve udp_listen: %w", err)
		}
		uc, err := net.ListenUDP("udp4", ua)
		if err != nil {
			return fmt.Errorf("listen udp: %w", err)
		}
		s.udpConn = uc
		s.udpPort = uc.LocalAddr().(*net.UDPAddr).Port
		go s.udpLoop()
	}

	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		s.closeUDP()
		return fmt.Errorf("listen tcp: %w", err)
	}
	if s.cfg.TLSCert != "" {
		mgr, err := certmgr.New(certmgr.Options{
			CertPath:   s.cfg.TLSCert,
			KeyPath:    s.cfg.TLSKey,
			SourceDir:  certSourceDir(s.cfg),
			PublicHost: s.cfg.PublicHost,
			Interval:   certSyncInterval(s.cfg),
			Logger:     s.log,
			OnUpdate:   s.broadcastCertUpdate,
		})
		if err != nil {
			ln.Close()
			s.closeUDP()
			return fmt.Errorf("create certificate manager: %w", err)
		}
		if err := mgr.LoadInitial(); err != nil {
			ln.Close()
			s.closeUDP()
			return fmt.Errorf("load tls certificate: %w", err)
		}
		s.certMgr = mgr
		ln = tls.NewListener(ln, &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: mgr.GetCertificate,
		})
	}
	s.listener = ln
	s.httpAddr = ln.Addr().String()

	mux := http.NewServeMux()
	mux.HandleFunc("/agent/ws", s.handleAgentWS)
	mux.HandleFunc("/relay/ws", s.handleRelayWS)
	mux.HandleFunc("/healthz", s.handleHealth)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		err := s.httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("http server stopped", "err", err)
		}
	}()
	if s.certMgr != nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.certCancel = cancel
		go s.certMgr.Watch(ctx)
	}
	s.log.Info("server listening", "http", s.httpAddr, "tls", s.cfg.TLSCert != "", "udp", s.UDPAddr())
	return nil
}

func certSourceDir(cfg *config.Server) string {
	if cfg.CertSync == nil {
		return ""
	}
	return cfg.CertSync.SourceDir
}

func certSyncInterval(cfg *config.Server) time.Duration {
	if cfg.CertSync == nil || cfg.CertSync.IntervalSeconds <= 0 {
		return certmgr.DefaultInterval
	}
	return time.Duration(cfg.CertSync.IntervalSeconds) * time.Second
}

// broadcastCertUpdate notifies currently connected control sessions that the
// server certificate changed. This is informational only: clients validate the
// certificate with their existing trust roots and never replace those roots
// from this message.
func (s *Server) broadcastCertUpdate(u certmgr.Update) {
	env, err := protocol.NewEnvelope(protocol.TypeServerCertUpdate, "", "", "", protocol.ServerCertUpdateData{
		CertPEM:  string(u.CertPEM),
		NotAfter: u.NotAfter.Unix(),
	})
	if err != nil {
		s.log.Warn("certificate update push error", "err", err)
		return
	}
	b, err := json.Marshal(env)
	if err != nil {
		s.log.Warn("certificate update push marshal", "err", err)
		return
	}
	s.mu.Lock()
	sessions := make([]*agentSession, 0, len(s.sessions))
	for _, as := range s.sessions {
		sessions = append(sessions, as)
	}
	s.mu.Unlock()
	for _, as := range sessions {
		if as.enqueueRaw(b) {
			s.log.Info("certificate update push", "role", as.role, "not_after", u.NotAfter.Format(time.RFC3339))
		} else {
			s.log.Warn("certificate update push failed", "role", as.role)
		}
	}
}

// Shutdown stops listeners and closes all active sessions.
func (s *Server) Shutdown(ctx context.Context) error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		if s.certCancel != nil {
			s.certCancel()
		}
		s.mu.Lock()
		s.closed = true
		sessions := make([]*agentSession, 0, len(s.sessions))
		for _, as := range s.sessions {
			sessions = append(sessions, as)
		}
		s.sessions = map[protocol.Role]*agentSession{}
		s.cookies = map[[16]byte]*agentSession{}
		s.p2p = map[protocol.Role]*p2pPrep{}
		s.mu.Unlock()
		for _, as := range sessions {
			as.close()
		}
		s.relayMgr.closeAll()
		if s.httpSrv != nil {
			err = s.httpSrv.Shutdown(ctx)
		} else if s.listener != nil {
			_ = s.listener.Close()
		}
		s.closeUDP()
	})
	return err
}

func (s *Server) closeUDP() {
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
}

// HTTPAddr returns the bound TCP address.
func (s *Server) HTTPAddr() string { return s.httpAddr }

// UDPAddr returns the bound UDP address, or an empty string when disabled.
func (s *Server) UDPAddr() string {
	if s.udpConn == nil {
		return ""
	}
	return s.udpConn.LocalAddr().String()
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"service":"p2p-transfer-server"}`))
}

// ---- WebSocket session ----

type agentSession struct {
	srv        *Server
	role       protocol.Role
	ip         string
	conn       *websocket.Conn
	cookie     [16]byte
	relayToken string
	sendCh     chan []byte
	done       chan struct{}
	closeOnce  sync.Once

	udpAddr *net.UDPAddr // guarded by srv.mu
}

func (as *agentSession) enqueueRaw(b []byte) bool {
	select {
	case as.sendCh <- b:
		return true
	case <-as.done:
		return false
	default:
		// A slow client must not let control messages grow without bound.
		as.close()
		return false
	}
}

func (as *agentSession) sendEnvelope(env protocol.Envelope) bool {
	b, err := json.Marshal(env)
	if err != nil {
		as.srv.log.Warn("marshal control message", "err", err)
		return false
	}
	return as.enqueueRaw(b)
}

func (as *agentSession) writeLoop() {
	for {
		select {
		case b := <-as.sendCh:
			_ = as.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := as.conn.WriteMessage(websocket.TextMessage, b); err != nil {
				as.close()
				return
			}
		case <-as.done:
			return
		}
	}
}

func (as *agentSession) pingLoop() {
	t := time.NewTicker(pingPeriod)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if err := as.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
				as.close()
				return
			}
		case <-as.done:
			return
		}
	}
}

func (as *agentSession) close() {
	as.closeOnce.Do(func() {
		close(as.done)
		_ = as.conn.Close()
		as.srv.removeSession(as)
	})
}

// removeSession removes the session if it is still the registered one and
// notifies the peer.
func (s *Server) removeSession(as *agentSession) {
	s.mu.Lock()
	current := s.sessions[as.role] == as
	if current {
		delete(s.sessions, as.role)
	}
	delete(s.cookies, as.cookie)
	for role := range s.p2p {
		if role == as.role {
			delete(s.p2p, role)
		}
	}
	peer := s.sessions[as.role.Other()]
	wasClosed := s.closed
	s.mu.Unlock()
	if current && !wasClosed {
		s.log.Info("client disconnected", "role", as.role, "ip", as.ip)
	}
	if current && peer != nil && !wasClosed {
		s.notifyPeer(as.role.Other(), false)
	}
}

func (s *Server) notifyPeer(role protocol.Role, online bool) {
	s.mu.Lock()
	peer := s.sessions[role]
	s.mu.Unlock()
	if peer == nil {
		return
	}
	// role is the recipient. Its peer is the other role.
	data, _ := json.Marshal(protocol.PeerStatusData{Role: string(role.Other()), Online: online})
	peer.sendEnvelope(protocol.Envelope{Type: protocol.TypePeerStatus, Data: data})
	s.log.Info("peer status", "role", role, "peer", role.Other(), "online", online)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) logAuthFailure(ip string, role string, endpoint string, reason string) {
	if role != string(protocol.RoleWindows) && role != string(protocol.RoleUbuntu) {
		role = "unknown"
	}
	// Fail2ban matches the AUTH_FAILURE message and the ip= field.
	s.log.Warn("AUTH_FAILURE", "ip", ip, "role", role, "endpoint", endpoint, "reason", reason)
}

func (s *Server) passwordFor(role protocol.Role) string {
	if role == protocol.RoleWindows {
		return s.cfg.WindowsPassword
	}
	return s.cfg.UbuntuPassword
}

// ---- authentication ----

func beginAuth(conn *websocket.Conn) ([]byte, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
	if err := conn.WriteJSON(protocol.AuthChallenge{
		Type:        protocol.TypeAuthChallenge,
		ServerNonce: base64.StdEncoding.EncodeToString(nonce),
	}); err != nil {
		return nil, err
	}
	return nonce, nil
}

type authOutcome struct {
	role         protocol.Role
	clientNonce  string
	password     string
	sessionToken string
}

// verifyAuthChallenge reads and verifies the client's proof. On failure it
// has already sent auth_error; the caller must close the connection.
func (s *Server) verifyAuthChallenge(conn *websocket.Conn, serverNonce []byte, ip, endpoint string) (*authOutcome, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(authTimeout))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		return nil, false
	}
	var resp protocol.AuthResponse
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Type != protocol.TypeAuthResponse {
		s.logAuthFailure(ip, "unknown", endpoint, "bad_auth_message")
		s.sendAuthError(conn, 4401, "bad authentication message")
		return nil, false
	}
	role, err := protocol.ParseRole(resp.Role)
	if err != nil {
		s.logAuthFailure(ip, resp.Role, endpoint, "unknown_role")
		s.sendAuthError(conn, 4401, "authentication failed")
		return nil, false
	}
	pw := s.passwordFor(role)
	if pw == "" {
		s.logAuthFailure(ip, string(role), endpoint, "bad_proof")
		s.sendAuthError(conn, 4401, "authentication failed")
		return nil, false
	}
	cn, err := base64.StdEncoding.DecodeString(resp.ClientNonce)
	if err != nil || len(cn) != 32 {
		s.logAuthFailure(ip, string(role), endpoint, "bad_nonce")
		s.sendAuthError(conn, 4401, "authentication failed")
		return nil, false
	}
	expected := protocol.AuthProof(pw, role, serverNonce, cn, "client")
	if !hmac.Equal([]byte(expected), []byte(resp.Proof)) {
		s.logAuthFailure(ip, string(role), endpoint, "bad_proof")
		s.sendAuthError(conn, 4401, "authentication failed")
		return nil, false
	}
	return &authOutcome{role: role, clientNonce: resp.ClientNonce, password: pw, sessionToken: resp.SessionToken}, true
}

func serverAuthProof(out *authOutcome, serverNonce []byte) string {
	cn, _ := base64.StdEncoding.DecodeString(out.clientNonce)
	return protocol.AuthProof(out.password, out.role, serverNonce, cn, "server")
}

func (s *Server) sendAuthError(conn *websocket.Conn, code int, message string) {
	_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
	_ = conn.WriteJSON(protocol.AuthError{Type: protocol.TypeAuthError, Message: message, Code: code})
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, message), time.Now().Add(writeWait))
}

func (s *Server) udpAdvertise(r *http.Request) (string, int, error) {
	port := s.udpPort
	if port == 0 {
		_, p, err := net.SplitHostPort(s.cfg.UDPListen)
		if err == nil {
			_, _ = fmt.Sscanf(p, "%d", &port)
		}
	}
	if port == 0 {
		return "", 0, errors.New("udp disabled")
	}
	host := s.cfg.UDPPublicHost
	if host == "" {
		host = r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
	}
	if host == "" {
		return "", 0, errors.New("no public host")
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port)), port, nil
}

func (s *Server) handleAgentWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	if err := s.serveAgentConn(conn, r); err != nil {
		if !errors.Is(err, context.Canceled) && !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
			s.log.Warn("agent websocket ended", "ip", remoteIP(r), "err", err)
		}
		_ = conn.Close()
	}
}

func (s *Server) serveAgentConn(conn *websocket.Conn, r *http.Request) error {
	ip := remoteIP(r)
	conn.SetReadLimit(maxControlMsg)
	serverNonce, err := beginAuth(conn)
	if err != nil {
		return err
	}
	out, ok := s.verifyAuthChallenge(conn, serverNonce, ip, "control")
	if !ok {
		_ = conn.Close()
		return context.Canceled
	}

	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		_ = conn.Close()
		return err
	}
	tokenRaw := make([]byte, 24)
	if _, err := rand.Read(tokenRaw); err != nil {
		_ = conn.Close()
		return err
	}
	as := &agentSession{
		srv:        s,
		role:       out.role,
		ip:         ip,
		conn:       conn,
		relayToken: hex.EncodeToString(tokenRaw),
		sendCh:     make(chan []byte, 256),
		done:       make(chan struct{}),
	}
	copy(as.cookie[:], cookie)

	udpAddr, udpPort, udpErr := s.udpAdvertise(r)
	var peerOnline bool

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return nil
	}
	if _, exists := s.sessions[out.role]; exists {
		s.mu.Unlock()
		s.log.Warn("SLOT_BUSY", "role", out.role, "ip", ip)
		s.sendAuthError(conn, 4403, "role already connected")
		_ = conn.Close()
		return context.Canceled
	}
	peerOnline = s.sessions[out.role.Other()] != nil
	s.sessions[out.role] = as
	s.cookies[as.cookie] = as
	// A fresh control session invalidates any pending P2P preparation.
	delete(s.p2p, out.role)
	s.mu.Unlock()

	ack := protocol.AuthOK{
		Type:        protocol.TypeAuthOK,
		ServerProof: serverAuthProof(out, serverNonce),
		Role:        string(out.role),
		PeerOnline:  peerOnline,
		RelayToken:  as.relayToken,
	}
	if udpErr == nil {
		ack.UDPAddr = udpAddr
		ack.UDPPort = udpPort
		ack.UDPCookie = hex.EncodeToString(as.cookie[:])
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
	if err := conn.WriteJSON(ack); err != nil {
		as.close()
		return err
	}

	// Control writes are now serialized by writeLoop.
	go as.writeLoop()
	go as.pingLoop()
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})
	s.notifyPeer(out.role.Other(), true)
	s.log.Info("client connected", "event", "LOGIN_OK", "role", out.role, "ip", ip, "peer_online", peerOnline)

	defer as.close()
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			s.log.Warn("invalid control message", "role", as.role, "ip", as.ip, "err", err)
			continue
		}
		if env.From != "" {
			// Clients must not spoof the originating role.
			env.From = ""
		}
		switch env.Type {
		case protocol.TypeP2PPrepare:
			s.handleP2PPrepare(as, env)
		default:
			if !isForwardable(env.Type) {
				continue
			}
			peerRole := as.role.Other()
			if env.To != "" && env.To != string(peerRole) {
				continue
			}
			env.From = string(as.role)
			env.To = string(peerRole)
			s.logTransferOutcome(env)
			s.forward(env, peerRole)
		}
	}
}

// logTransferOutcome records only failures and cancellations visible in the
// control stream. Routine successful file transfer messages are deliberately
// not logged by the server.
func (s *Server) logTransferOutcome(env protocol.Envelope) {
	switch env.Type {
	case protocol.TypeJobReject:
		var d protocol.JobRejectData
		if json.Unmarshal(env.Data, &d) == nil && d.Error != "" {
			s.log.Warn("transfer rejected", "from", env.From, "job", env.JobID, "error", d.Error)
		}
	case protocol.TypeJobEnd:
		var d protocol.JobEndData
		if json.Unmarshal(env.Data, &d) != nil {
			return
		}
		switch d.Status {
		case "", "completed":
			return
		case "cancelled":
			s.log.Info("transfer cancelled", "from", env.From, "job", env.JobID)
		default:
			s.log.Warn("transfer failed", "from", env.From, "job", env.JobID, "status", d.Status, "error", d.Error)
		}
	}
}

func isForwardable(typ string) bool {
	switch typ {
	case protocol.TypeListDirReq, protocol.TypeListDirResp,
		protocol.TypeJobRequest, protocol.TypeJobOffer, protocol.TypeJobAccept,
		protocol.TypeJobReject, protocol.TypeJobCancel, protocol.TypeJobEnd,
		protocol.TypeP2PReady, protocol.TypeP2PGo, protocol.TypeRelaySwitch:
		return true
	default:
		return false
	}
}

func (s *Server) forward(env protocol.Envelope, peerRole protocol.Role) {
	s.mu.Lock()
	peer := s.sessions[peerRole]
	s.mu.Unlock()
	if peer == nil {
		// Wake the sender immediately; clients also track peer_status.
		s.mu.Lock()
		sender := s.sessions[protocol.Role(env.From)]
		s.mu.Unlock()
		if sender != nil {
			data, _ := json.Marshal(protocol.PeerStatusData{Role: string(peerRole), Online: false})
			sender.sendEnvelope(protocol.Envelope{Type: protocol.TypePeerOffline, ID: env.ID, JobID: env.JobID, Data: data})
		}
		return
	}
	peer.sendEnvelope(env)
}

func (s *Server) handleP2PPrepare(as *agentSession, env protocol.Envelope) {
	var p protocol.P2PPrepareData
	if len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, &p); err != nil {
			s.log.Warn("invalid p2p_prepare", "role", as.role, "err", err)
			return
		}
	}
	// Keep only syntactic host:port candidates and bound their count.
	clean := make([]string, 0, len(p.Candidates))
	seen := map[string]bool{}
	for _, c := range p.Candidates {
		if len(clean) >= 32 {
			break
		}
		ua, err := net.ResolveUDPAddr("udp4", c)
		if err != nil || ua == nil || ua.IP == nil || ua.IP.To4() == nil || ua.IP.IsUnspecified() || ua.Port <= 0 {
			continue
		}
		k := ua.String()
		if !seen[k] {
			seen[k] = true
			clean = append(clean, k)
		}
	}

	type outbound struct {
		role protocol.Role
		data protocol.P2PInfoData
	}
	var sends []outbound
	s.mu.Lock()
	if s.closed || s.sessions[as.role] != as {
		s.mu.Unlock()
		return
	}
	peerRole := as.role.Other()
	peer := s.sessions[peerRole]
	if peer == nil {
		s.mu.Unlock()
		return
	}
	other := s.p2p[peerRole]
	if other != nil && other.jobID != env.JobID {
		// A stale preparation for a different job must not be paired.
		delete(s.p2p, peerRole)
		other = nil
	}
	if other == nil {
		s.p2p[as.role] = &p2pPrep{jobID: env.JobID, candidates: clean}
		s.mu.Unlock()
		return
	}
	delete(s.p2p, peerRole)
	delete(s.p2p, as.role)

	sid := make([]byte, 16)
	if _, err := rand.Read(sid); err != nil {
		s.mu.Unlock()
		return
	}
	addObserved := func(cands []string, target *net.UDPAddr) []string {
		out := make([]string, 0, len(cands)+1)
		seen := map[string]bool{}
		for _, c := range cands {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
		if target != nil {
			if k := target.String(); !seen[k] {
				out = append(out, k)
			}
		}
		return out
	}
	// Each side gets the other's local candidates and the address the server
	// observed for the other side on its UDP registration socket.
	sends = append(sends,
		outbound{role: as.role, data: protocol.P2PInfoData{
			SessionID:  hex.EncodeToString(sid),
			Candidates: addObserved(other.candidates, peer.udpAddr),
		}},
		outbound{role: peerRole, data: protocol.P2PInfoData{
			SessionID:  hex.EncodeToString(sid),
			Candidates: addObserved(clean, as.udpAddr),
		}},
	)
	s.mu.Unlock()

	for _, so := range sends {
		s.sendToRole(so.role, protocol.Envelope{Type: protocol.TypeP2PInfo, JobID: env.JobID, To: string(so.role), Data: mustJSON(so.data)})
	}
}

func (s *Server) sendToRole(role protocol.Role, env protocol.Envelope) {
	s.mu.Lock()
	as := s.sessions[role]
	s.mu.Unlock()
	if as != nil {
		as.sendEnvelope(env)
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
