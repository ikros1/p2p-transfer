package server

import (
	"crypto/hmac"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"p2p-transfer/internal/protocol"
)

type relayPending struct {
	conn  *websocket.Conn
	ready chan *websocket.Conn
	timer *time.Timer
}

type relayManager struct {
	mu      sync.Mutex
	pending map[string]*relayPending
	active  map[*websocket.Conn]struct{}
	closed  bool
	done    chan struct{}
}

func newRelayManager() *relayManager {
	return &relayManager{
		pending: map[string]*relayPending{},
		active:  map[*websocket.Conn]struct{}{},
		done:    make(chan struct{}),
	}
}

func relayKey(job string, role protocol.Role) string { return job + "|" + string(role) }

// join pairs the Windows and Ubuntu relay connections for one job.
func (rm *relayManager) join(job string, role protocol.Role, conn *websocket.Conn) (*websocket.Conn, error) {
	selfKey := relayKey(job, role)
	peerKey := relayKey(job, role.Other())

	rm.mu.Lock()
	if rm.closed {
		rm.mu.Unlock()
		return nil, errors.New("relay manager closed")
	}
	if _, exists := rm.pending[selfKey]; exists {
		rm.mu.Unlock()
		return nil, errors.New("a relay connection for this role is already pending")
	}
	if p, ok := rm.pending[peerKey]; ok {
		delete(rm.pending, peerKey)
		if p.timer != nil {
			p.timer.Stop()
		}
		select {
		case p.ready <- conn:
		default:
		}
		rm.active[conn] = struct{}{}
		rm.active[p.conn] = struct{}{}
		rm.mu.Unlock()
		return p.conn, nil
	}
	p := &relayPending{conn: conn, ready: make(chan *websocket.Conn, 1)}
	p.timer = time.AfterFunc(relayPairTimeout, func() {
		rm.mu.Lock()
		if rm.pending[selfKey] == p {
			delete(rm.pending, selfKey)
		}
		rm.mu.Unlock()
	})
	rm.pending[selfKey] = p
	rm.mu.Unlock()

	select {
	case peer := <-p.ready:
		return peer, nil
	case <-p.timer.C:
		return nil, errors.New("timed out waiting for relay peer")
	case <-rm.done:
		return nil, errors.New("relay manager closed")
	}
}

func (rm *relayManager) release(conn *websocket.Conn) {
	rm.mu.Lock()
	delete(rm.active, conn)
	rm.mu.Unlock()
}

func (rm *relayManager) closeAll() {
	rm.mu.Lock()
	if rm.closed {
		rm.mu.Unlock()
		return
	}
	rm.closed = true
	close(rm.done)
	conns := make([]*websocket.Conn, 0, len(rm.active)+len(rm.pending))
	for c := range rm.active {
		conns = append(conns, c)
	}
	for _, p := range rm.pending {
		conns = append(conns, p.conn)
		if p.timer != nil {
			p.timer.Stop()
		}
	}
	rm.pending = map[string]*relayPending{}
	rm.active = map[*websocket.Conn]struct{}{}
	rm.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *Server) handleRelayWS(w http.ResponseWriter, r *http.Request) {
	jobID := r.URL.Query().Get("job")
	if jobID == "" || len(jobID) > 128 {
		http.Error(w, "missing job", http.StatusBadRequest)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(256 << 10)
	ip := remoteIP(r)
	serverNonce, err := beginAuth(conn)
	if err != nil {
		return
	}
	out, ok := s.verifyAuthChallenge(conn, serverNonce, ip, "relay")
	if !ok {
		return
	}
	// A relay connection is only valid with a session token that was sent to
	// the currently registered control connection for this role. Knowing the
	// static password alone is not enough to create a third client.
	s.mu.Lock()
	ctrl := s.sessions[out.role]
	var currentToken string
	if ctrl != nil {
		currentToken = ctrl.relayToken
	}
	s.mu.Unlock()
	if ctrl == nil || out.sessionToken == "" || !hmac.Equal([]byte(currentToken), []byte(out.sessionToken)) {
		s.logAuthFailure(ip, string(out.role), "relay", "bad_session_token")
		s.sendAuthError(conn, 4401, "relay authentication failed")
		return
	}

	ack := protocol.AuthOK{
		Type:        protocol.TypeAuthOK,
		ServerProof: serverAuthProof(out, serverNonce),
		Role:        string(out.role),
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
	if err := conn.WriteJSON(ack); err != nil {
		return
	}

	peer, err := s.relayMgr.join(jobID, out.role, conn)
	if err != nil {
		s.log.Warn("relay join failed", "job", jobID, "role", out.role, "ip", ip, "err", err)
		return
	}
	s.log.Info("relay paired", "job", jobID, "role", out.role)
	defer s.relayMgr.release(conn)
	// The two handlers each forward their own connection into the peer.
	// Closing both on any error prevents a half-open relay.
	defer peer.Close()
	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})
	go func() {
		t := time.NewTicker(pingPeriod)
		defer t.Stop()
		for range t.C {
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait)); err != nil {
				_ = conn.Close()
				return
			}
		}
	}()
	for {
		mt, data, err := conn.ReadMessage()
		if err != nil {
			if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				s.log.Warn("relay read ended", "job", jobID, "role", out.role, "err", err)
			}
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		if mt != websocket.BinaryMessage {
			continue
		}
		_ = peer.SetWriteDeadline(time.Now().Add(writeWait))
		if err := peer.WriteMessage(websocket.BinaryMessage, data); err != nil {
			s.log.Warn("relay write failed", "job", jobID, "role", out.role, "err", err)
			return
		}
	}
}
