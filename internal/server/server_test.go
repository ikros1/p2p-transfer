package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"p2p-transfer/internal/certmgr"
	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newAuthTestServer(t *testing.T, logs *syncBuffer) *Server {
	t.Helper()
	cfg := &config.Server{
		Listen:          "127.0.0.1:0",
		WindowsPassword: "win-secret",
		UbuntuPassword:  "ubu-secret",
		UDPListen:       "127.0.0.1:0",
		UDPPublicHost:   "127.0.0.1",
		LogLevel:        "debug",
	}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s := New(cfg, log)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Shutdown(ctx)
	})
	return s
}

type authAttempt struct {
	conn *websocket.Conn
	ok   *protocol.AuthOK
	ae   *protocol.AuthError
}

func authAttemptTo(t *testing.T, addr string, role protocol.Role, password string) *authAttempt {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws://"+addr+"/agent/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ch protocol.AuthChallenge
	if err := conn.ReadJSON(&ch); err != nil {
		t.Fatal(err)
	}
	sn, err := base64.StdEncoding.DecodeString(ch.ServerNonce)
	if err != nil {
		t.Fatal(err)
	}
	cn := []byte("0123456789abcdef0123456789abcdef")
	resp := protocol.AuthResponse{
		Type:        protocol.TypeAuthResponse,
		Role:        string(role),
		ClientNonce: base64.StdEncoding.EncodeToString(cn),
		Proof:       protocol.AuthProof(password, role, sn, cn, "client"),
	}
	if err := conn.WriteJSON(resp); err != nil {
		t.Fatal(err)
	}
	_, raw, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var probe struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(raw, &probe)
	a := &authAttempt{conn: conn}
	if probe.Type == protocol.TypeAuthOK {
		var ok protocol.AuthOK
		if err := json.Unmarshal(raw, &ok); err != nil {
			t.Fatal(err)
		}
		a.ok = &ok
	} else {
		var ae protocol.AuthError
		if err := json.Unmarshal(raw, &ae); err != nil {
			t.Fatal(err)
		}
		a.ae = &ae
	}
	return a
}

func TestWrongPasswordLogsAuthFailureAndRejects(t *testing.T) {
	var logs syncBuffer
	s := newAuthTestServer(t, &logs)
	a := authAttemptTo(t, s.HTTPAddr(), protocol.RoleWindows, "wrong-password")
	defer a.conn.Close()
	if a.ae == nil {
		t.Fatalf("expected auth error, got %+v", a.ok)
	}
	if a.ae.Code != 4401 {
		t.Fatalf("expected 4401, got %+v", *a.ae)
	}
	logText := logs.String()
	if !strings.Contains(logText, "AUTH_FAILURE") || !strings.Contains(logText, "ip=127.0.0.1") {
		t.Fatalf("expected fail2ban-compatible log, got %q", logText)
	}
	if strings.Contains(logText, "wrong-password") {
		t.Fatalf("password was logged")
	}
}

func TestOnlyTwoRoleSlotsAreAllowed(t *testing.T) {
	var logs syncBuffer
	s := newAuthTestServer(t, &logs)
	win := authAttemptTo(t, s.HTTPAddr(), protocol.RoleWindows, "win-secret")
	defer win.conn.Close()
	if win.ok == nil {
		t.Fatalf("windows auth failed: %+v", win.ae)
	}
	ubu := authAttemptTo(t, s.HTTPAddr(), protocol.RoleUbuntu, "ubu-secret")
	defer ubu.conn.Close()
	if ubu.ok == nil || !ubu.ok.PeerOnline {
		t.Fatalf("ubuntu auth/peer status wrong: %+v", ubu)
	}
	beforeCount := strings.Count(logs.String(), "AUTH_FAILURE")
	third := authAttemptTo(t, s.HTTPAddr(), protocol.RoleWindows, "win-secret")
	defer third.conn.Close()
	if third.ae == nil || third.ae.Code != 4403 {
		t.Fatalf("third client was not rejected with 4403: %+v", third)
	}
	after := strings.Count(logs.String(), "AUTH_FAILURE")
	if after != beforeCount {
		t.Fatalf("slot rejection must not be logged as auth failure")
	}
	if !strings.Contains(logs.String(), "SLOT_BUSY") {
		t.Fatalf("slot rejection was not logged")
	}
	if !strings.Contains(logs.String(), "client connected") || !strings.Contains(logs.String(), "LOGIN_OK") {
		t.Fatalf("valid clients were not logged as LOGIN_OK")
	}
}

func TestCertificateUpdateIsPushedToOnlineClient(t *testing.T) {
	var logs syncBuffer
	s := newAuthTestServer(t, &logs)
	a := authAttemptTo(t, s.HTTPAddr(), protocol.RoleWindows, "win-secret")
	defer a.conn.Close()
	if a.ok == nil {
		t.Fatalf("auth failed: %+v", a.ae)
	}
	s.broadcastCertUpdate(certmgr.Update{CertPEM: []byte("not-a-real-cert"), NotAfter: time.Now().Add(time.Hour)})
	_ = a.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, raw, err := a.conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var env protocol.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	if env.Type != protocol.TypeServerCertUpdate {
		t.Fatalf("push type = %q", env.Type)
	}
	if !strings.Contains(logs.String(), "certificate update push") {
		t.Fatalf("push was not logged: %q", logs.String())
	}
}

func TestServerTransferLoggingSkipsSuccessAndLogsFailures(t *testing.T) {
	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	s := New(&config.Server{}, log)

	data, _ := json.Marshal(protocol.JobEndData{Status: "completed"})
	s.logTransferOutcome(protocol.Envelope{Type: protocol.TypeJobEnd, From: "windows", JobID: "job-ok", Data: data})
	if strings.Contains(logs.String(), "transfer") {
		t.Fatalf("successful transfer was logged: %q", logs.String())
	}
	data, _ = json.Marshal(protocol.JobEndData{Status: "failed", Error: "hash mismatch"})
	s.logTransferOutcome(protocol.Envelope{Type: protocol.TypeJobEnd, From: "windows", JobID: "job-bad", Data: data})
	if !strings.Contains(logs.String(), "transfer failed") || !strings.Contains(logs.String(), "job=job-bad") {
		t.Fatalf("failed transfer was not logged: %q", logs.String())
	}
	data, _ = json.Marshal(protocol.JobEndData{Status: "cancelled"})
	s.logTransferOutcome(protocol.Envelope{Type: protocol.TypeJobEnd, From: "windows", JobID: "job-cancel", Data: data})
	if !strings.Contains(logs.String(), "transfer cancelled") {
		t.Fatalf("cancelled transfer was not logged: %q", logs.String())
	}
}

func TestRelayRequiresSessionToken(t *testing.T) {
	// A password alone must not open a relay socket without the session
	// token delivered to the registered control connection.
	var logs syncBuffer
	s := newAuthTestServer(t, &logs)
	conn, _, err := websocket.DefaultDialer.Dial("ws://"+s.HTTPAddr()+"/relay/ws?job=abc", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ch protocol.AuthChallenge
	if err := conn.ReadJSON(&ch); err != nil {
		t.Fatal(err)
	}
	sn, _ := base64.StdEncoding.DecodeString(ch.ServerNonce)
	cn := []byte("0123456789abcdef0123456789abcdef")
	resp := protocol.AuthResponse{
		Type:         protocol.TypeAuthResponse,
		Role:         string(protocol.RoleWindows),
		ClientNonce:  base64.StdEncoding.EncodeToString(cn),
		Proof:        protocol.AuthProof("win-secret", protocol.RoleWindows, sn, cn, "client"),
		SessionToken: "not-a-real-token",
	}
	if err := conn.WriteJSON(resp); err != nil {
		t.Fatal(err)
	}
	_, raw, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var ae protocol.AuthError
	if err := json.Unmarshal(raw, &ae); err != nil || ae.Type != protocol.TypeAuthError || ae.Code != 4401 {
		t.Fatalf("expected relay auth error, got %s (%v)", string(raw), err)
	}
	if !strings.Contains(logs.String(), "endpoint=relay") || !strings.Contains(logs.String(), "AUTH_FAILURE") {
		t.Fatalf("expected relay AUTH_FAILURE log, got %q", logs.String())
	}
}
