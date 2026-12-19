package agent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

const (
	wsWriteWait = 10 * time.Second
	wsPongWait  = 90 * time.Second
)

// authRejectedError means the server answered auth_error/4401. Retrying with
// the same config would only produce more failed logins (and fail2ban hits),
// so the agent stops reconnecting until restarted.
type authRejectedError struct {
	Code    int
	Message string
}

func (e *authRejectedError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "authentication rejected"
}

// slotBusyError means this role is already connected. It is safe to retry
// because the server does not count it as an authentication failure.
type slotBusyError struct{}

func (slotBusyError) Error() string { return "该角色已有客户端在线" }

func wsEndpoint(base, path, rawQuery string) (string, bool, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", false, err
	}
	secure := false
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		u.Scheme = "ws"
	case "https", "wss":
		u.Scheme = "wss"
		secure = true
	default:
		return "", false, fmt.Errorf("unsupported server_url scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", false, errors.New("server_url has no host")
	}
	u.Path = path
	u.RawQuery = rawQuery
	return u.String(), secure, nil
}

func tlsConfigFor(cfg *config.Client, secure bool, host string) (*tls.Config, error) {
	if !secure {
		return nil, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if cfg.CACert != "" {
		pem, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_cert contains no usable certificates")
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

// dialAuthenticated performs the WebSocket upgrade and mutual static-password
// challenge-response. sessionToken is required for relay connections.
func dialAuthenticated(ctx context.Context, cfg *config.Client, role protocol.Role, endpoint, jobID, sessionToken string) (*websocket.Conn, *protocol.AuthOK, error) {
	path := "/agent/ws"
	query := ""
	if endpoint == "relay" {
		path = "/relay/ws"
		q := url.Values{}
		q.Set("job", jobID)
		query = q.Encode()
	}
	wsURL, secure, err := wsEndpoint(cfg.ServerURL, path, query)
	if err != nil {
		return nil, nil, err
	}
	u, _ := url.Parse(wsURL)
	tlsCfg, err := tlsConfigFor(cfg, secure, u.Hostname())
	if err != nil {
		return nil, nil, err
	}
	dialer := websocket.Dialer{
		Proxy:            http.ProxyFromEnvironment,
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig:  tlsCfg,
		ReadBufferSize:   4096,
		WriteBufferSize:  4096,
	}
	conn, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return nil, nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = conn.Close()
		}
	}()

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var challenge protocol.AuthChallenge
	if err := conn.ReadJSON(&challenge); err != nil {
		return nil, nil, fmt.Errorf("read auth challenge: %w", err)
	}
	if challenge.Type != protocol.TypeAuthChallenge {
		return nil, nil, errors.New("protocol error: expected auth_challenge")
	}
	serverNonce, err := base64.StdEncoding.DecodeString(challenge.ServerNonce)
	if err != nil || len(serverNonce) != 32 {
		return nil, nil, errors.New("invalid server nonce")
	}
	clientNonce := make([]byte, 32)
	if _, err := rand.Read(clientNonce); err != nil {
		return nil, nil, err
	}
	proof := protocol.AuthProof(cfg.Password, role, serverNonce, clientNonce, "client")
	resp := protocol.AuthResponse{
		Type:        protocol.TypeAuthResponse,
		Role:        string(role),
		ClientNonce: base64.StdEncoding.EncodeToString(clientNonce),
		Proof:       proof,
	}
	if endpoint == "relay" {
		resp.SessionToken = sessionToken
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	if err := conn.WriteJSON(resp); err != nil {
		return nil, nil, err
	}

	_, raw, err := conn.ReadMessage()
	if err != nil {
		return nil, nil, fmt.Errorf("read auth response: %w", err)
	}
	var probe struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, nil, errors.New("invalid authentication reply")
	}
	if probe.Type == protocol.TypeAuthError {
		var ae protocol.AuthError
		_ = json.Unmarshal(raw, &ae)
		if endpoint == "control" && ae.Code == 4403 {
			return nil, nil, slotBusyError{}
		}
		return nil, nil, &authRejectedError{Code: ae.Code, Message: ae.Message}
	}
	var ok protocol.AuthOK
	if err := json.Unmarshal(raw, &ok); err != nil || ok.Type != protocol.TypeAuthOK {
		return nil, nil, errors.New("invalid auth_ok")
	}
	cn, _ := base64.StdEncoding.DecodeString(resp.ClientNonce)
	want := protocol.AuthProof(cfg.Password, role, serverNonce, cn, "server")
	if ok.ServerProof == "" || !hmacEqual(want, ok.ServerProof) {
		return nil, nil, errors.New("server authentication proof mismatch")
	}
	if ok.Role != string(role) {
		return nil, nil, errors.New("server returned unexpected role")
	}

	cleanup = false
	// Server pings keep the read deadline alive; any inbound data or pong also
	// refreshes it. A separate ping from the client is not required.
	_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		_ = conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(wsWriteWait))
		return nil
	})
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(wsPongWait))
	})
	return conn, &ok, nil
}

// controlClient serializes writes to the server control WebSocket.
type controlClient struct {
	conn      *websocket.Conn
	role      protocol.Role
	authOK    protocol.AuthOK
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    chan struct{}
}

func newControlClient(conn *websocket.Conn, role protocol.Role, ok *protocol.AuthOK) *controlClient {
	return &controlClient{conn: conn, role: role, authOK: *ok, closed: make(chan struct{})}
}

func (c *controlClient) send(env protocol.Envelope) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	select {
	case <-c.closed:
		return errors.New("control connection closed")
	default:
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	if err := c.conn.WriteJSON(env); err != nil {
		c.close()
		return err
	}
	return nil
}

func (c *controlClient) sendPayload(typ, id, jobID string, to protocol.Role, payload any) error {
	env, err := protocol.NewEnvelope(typ, id, jobID, string(to), payload)
	if err != nil {
		return err
	}
	return c.send(env)
}

func (c *controlClient) close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.conn.Close()
	})
}

func (c *controlClient) udpConfig() (string, []byte, bool) {
	if c.authOK.UDPAddr == "" || c.authOK.UDPCookie == "" {
		return "", nil, false
	}
	b, err := hex.DecodeString(c.authOK.UDPCookie)
	if err != nil || len(b) != 16 {
		return "", nil, false
	}
	return c.authOK.UDPAddr, b, true
}

// hmacEqual is a small wrapper kept here to avoid importing hmac at every
// call site in tests.
func hmacEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
