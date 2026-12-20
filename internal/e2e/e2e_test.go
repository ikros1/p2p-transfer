package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"p2p-transfer/internal/agent"
	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
	"p2p-transfer/internal/server"
)

type testEnv struct {
	t       *testing.T
	srv     *server.Server
	win     *agent.Agent
	ubu     *agent.Agent
	winRecv string
	ubuRecv string
	winSrc  string
	ubuSrc  string
	root    string
	srvLogs syncBuffer
}

type envOptions struct {
	allowRelay  bool
	disableUDP  bool
	p2pTimeout  int
	keepalive   int
	idleTimeout int
}

func discardLogger() *slog.Logger {
	if os.Getenv("P2P_TEST_LOGS") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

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

func waitForLog(t *testing.T, buf *syncBuffer, substr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for log %q; got %q", substr, buf.String())
}

func newEnv(t *testing.T, allowRelay bool) *testEnv {
	t.Helper()
	return newEnvOptions(t, envOptions{allowRelay: allowRelay})
}

func newEnvOptions(t *testing.T, opts envOptions) *testEnv {
	t.Helper()
	root := t.TempDir()
	e := &testEnv{
		t:       t,
		root:    root,
		winRecv: filepath.Join(root, "win-recv"),
		ubuRecv: filepath.Join(root, "ubu-recv"),
		winSrc:  filepath.Join(root, "win-src"),
		ubuSrc:  filepath.Join(root, "ubu-src"),
	}
	for _, d := range []string{e.winRecv, e.ubuRecv, e.winSrc, e.ubuSrc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p2pTimeout := opts.p2pTimeout
	if p2pTimeout <= 0 {
		p2pTimeout = 6
	}
	udpListen := "127.0.0.1:0"
	if opts.disableUDP {
		udpListen = "off"
	}
	srvCfg := &config.Server{
		Listen:          "127.0.0.1:0",
		WindowsPassword: "windows-password",
		UbuntuPassword:  "ubuntu-password",
		UDPListen:       udpListen,
		UDPPublicHost:   "127.0.0.1",
		LogLevel:        "error",
	}
	srvOut := io.Writer(&e.srvLogs)
	if os.Getenv("P2P_TEST_LOGS") != "" {
		srvOut = io.MultiWriter(&e.srvLogs, os.Stderr)
	}
	srvLog := slog.New(slog.NewTextHandler(srvOut, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.srv = server.New(srvCfg, srvLog)
	if err := e.srv.Start(); err != nil {
		t.Fatal(err)
	}
	winCfg := &config.Client{
		ServerURL:             "ws://" + e.srv.HTTPAddr(),
		Password:              srvCfg.WindowsPassword,
		ReceiveDir:            e.winRecv,
		StateDir:              filepath.Join(root, "win-state"),
		P2PTimeoutSeconds:     p2pTimeout,
		P2PKeepaliveSeconds:   opts.keepalive,
		P2PIdleTimeoutSeconds: opts.idleTimeout,
	}
	if opts.allowRelay {
		v := true
		winCfg.AllowRelay = &v
	}
	ubuCfg := &config.Client{
		ServerURL:             "ws://" + e.srv.HTTPAddr(),
		Password:              srvCfg.UbuntuPassword,
		ReceiveDir:            e.ubuRecv,
		StateDir:              filepath.Join(root, "ubu-state"),
		P2PTimeoutSeconds:     p2pTimeout,
		P2PKeepaliveSeconds:   opts.keepalive,
		P2PIdleTimeoutSeconds: opts.idleTimeout,
	}
	var err error
	e.win, err = agent.New(winCfg, protocol.RoleWindows, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	e.ubu, err = agent.New(ubuCfg, protocol.RoleUbuntu, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.win.Start(); err != nil {
		t.Fatal(err)
	}
	if err := e.ubu.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.win.Close()
		e.ubu.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = e.srv.Shutdown(ctx)
	})
	e.waitOnline()
	return e
}

// testCertificate creates a self-signed certificate valid for 127.0.0.1 so
// the WSS + ca_cert path can be exercised without external tooling.
func testCertificate(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "p2p-transfer-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	caPath string
}

func newTestPKI(t *testing.T, dir, host string) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "p2p-transfer-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(72 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return &testPKI{caCert: ca, caKey: key, caPEM: caPEM, caPath: caPath}
}

func (p *testPKI) issue(t *testing.T, host string, serial int64, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func writeCertPair(t *testing.T, dir string, certPEM, keyPEM []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func leafNotAfter(t *testing.T, certPEM []byte) time.Time {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("missing certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert.NotAfter
}

func newTLSEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	e := &testEnv{t: t, root: root}
	e.winRecv = filepath.Join(root, "win-recv")
	e.ubuRecv = filepath.Join(root, "ubu-recv")
	e.winSrc = filepath.Join(root, "win-src")
	e.ubuSrc = filepath.Join(root, "ubu-src")
	for _, d := range []string{e.winRecv, e.ubuRecv, e.winSrc, e.ubuSrc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	certPath, keyPath := testCertificate(t, root)
	srvCfg := &config.Server{
		Listen:          "127.0.0.1:0",
		TLSCert:         certPath,
		TLSKey:          keyPath,
		WindowsPassword: "windows-password",
		UbuntuPassword:  "ubuntu-password",
		UDPListen:       "127.0.0.1:0",
		UDPPublicHost:   "127.0.0.1",
		LogLevel:        "error",
	}
	e.srv = server.New(srvCfg, discardLogger())
	if err := e.srv.Start(); err != nil {
		t.Fatal(err)
	}
	base := "https://" + e.srv.HTTPAddr()
	winCfg := &config.Client{
		ServerURL:         base,
		Password:          srvCfg.WindowsPassword,
		CACert:            certPath,
		ReceiveDir:        e.winRecv,
		StateDir:          filepath.Join(root, "win-state"),
		P2PTimeoutSeconds: 6,
	}
	ubuCfg := &config.Client{
		ServerURL:         base,
		Password:          srvCfg.UbuntuPassword,
		CACert:            certPath,
		ReceiveDir:        e.ubuRecv,
		StateDir:          filepath.Join(root, "ubu-state"),
		P2PTimeoutSeconds: 6,
	}
	var err error
	e.win, err = agent.New(winCfg, protocol.RoleWindows, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	e.ubu, err = agent.New(ubuCfg, protocol.RoleUbuntu, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.win.Start(); err != nil {
		t.Fatal(err)
	}
	if err := e.ubu.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.win.Close()
		e.ubu.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = e.srv.Shutdown(ctx)
	})
	e.waitOnline()
	return e
}

func TestTLSCertificateHotReloadNotifiesClients(t *testing.T) {
	root := t.TempDir()
	e := &testEnv{t: t, root: root}
	e.winRecv = filepath.Join(root, "win-recv")
	e.ubuRecv = filepath.Join(root, "ubu-recv")
	e.winSrc = filepath.Join(root, "win-src")
	e.ubuSrc = filepath.Join(root, "ubu-src")
	for _, d := range []string{e.winRecv, e.ubuRecv, e.winSrc, e.ubuSrc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pki := newTestPKI(t, root, "127.0.0.1")
	source := filepath.Join(root, "baota-source")
	certDir := filepath.Join(root, "server-certs")
	now := time.Now()
	leaf1, key1 := pki.issue(t, "127.0.0.1", 1001, now.Add(-time.Hour), now.Add(12*time.Hour))
	writeCertPair(t, source, leaf1, key1)

	var srvLogs, winLogs, ubuLogs syncBuffer
	log := func(buf *syncBuffer) *slog.Logger {
		return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	srvCfg := &config.Server{
		Listen:          "127.0.0.1:0",
		TLSCert:         filepath.Join(certDir, "fullchain.pem"),
		TLSKey:          filepath.Join(certDir, "privkey.pem"),
		WindowsPassword: "windows-password",
		UbuntuPassword:  "ubuntu-password",
		UDPListen:       "127.0.0.1:0",
		UDPPublicHost:   "127.0.0.1",
		PublicHost:      "127.0.0.1",
		LogLevel:        "debug",
		CertSync:        &config.CertSync{SourceDir: source, IntervalSeconds: 1},
	}
	e.srv = server.New(srvCfg, log(&srvLogs))
	if err := e.srv.Start(); err != nil {
		t.Fatal(err)
	}
	base := "https://" + e.srv.HTTPAddr()
	winCfg := &config.Client{
		ServerURL:         base,
		Password:          srvCfg.WindowsPassword,
		CACert:            pki.caPath,
		ReceiveDir:        e.winRecv,
		StateDir:          filepath.Join(root, "win-state"),
		P2PTimeoutSeconds: 6,
	}
	ubuCfg := &config.Client{
		ServerURL:         base,
		Password:          srvCfg.UbuntuPassword,
		CACert:            pki.caPath,
		ReceiveDir:        e.ubuRecv,
		StateDir:          filepath.Join(root, "ubu-state"),
		P2PTimeoutSeconds: 6,
	}
	var err error
	e.win, err = agent.New(winCfg, protocol.RoleWindows, log(&winLogs))
	if err != nil {
		t.Fatal(err)
	}
	e.ubu, err = agent.New(ubuCfg, protocol.RoleUbuntu, log(&ubuLogs))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.win.Start(); err != nil {
		t.Fatal(err)
	}
	if err := e.ubu.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.win.Close()
		e.ubu.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = e.srv.Shutdown(ctx)
	})
	e.waitOnline()

	leaf2, key2 := pki.issue(t, "127.0.0.1", 1002, now.Add(-time.Hour), now.Add(36*time.Hour))
	writeCertPair(t, source, leaf2, key2)
	waitForLog(t, &srvLogs, "certificate update push", 8*time.Second)
	waitForLog(t, &winLogs, "server certificate update received", 8*time.Second)
	waitForLog(t, &ubuLogs, "server certificate update received", 8*time.Second)

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pki.caPEM) {
		t.Fatal("invalid test CA")
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", e.srv.HTTPAddr(), &tls.Config{
		ServerName: "127.0.0.1",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got := conn.ConnectionState().PeerCertificates[0].NotAfter
	want := leafNotAfter(t, leaf2)
	if !got.Equal(want) {
		t.Fatalf("new TLS connection still uses old certificate: %s, want %s", got, want)
	}
}

func TestTLSAuthenticatedTransfer(t *testing.T) {
	e := newTLSEnv(t)
	name := "tls.bin"
	src := filepath.Join(e.winSrc, name)
	makeFile(t, src, 1<<20)
	job := e.startWindowsToUbuntu(name)
	if job.Status != "completed" {
		t.Fatalf("tls job: %+v", *job)
	}
	if got, want := fileSHA(t, filepath.Join(e.ubuRecv, name)), fileSHA(t, src); got != want {
		t.Fatalf("tls transfer hash mismatch")
	}
}

func (e *testEnv) waitOnline() {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ws := e.win.Status()
		us := e.ubu.Status()
		if ws.ConnState == agent.ConnConnected && us.ConnState == agent.ConnConnected && ws.PeerOnline && us.PeerOnline {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	ws := e.win.Status()
	us := e.ubu.Status()
	e.t.Fatalf("clients did not become online: win=%+v ubu=%+v", ws, us)
}

func (e *testEnv) waitJob(a *agent.Agent, prevID string, timeout time.Duration) *agent.JobSnapshot {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := a.Status()
		if st.Job != nil && st.Job.ID != prevID && (st.Job.Status == "completed" || st.Job.Status == "failed" || st.Job.Status == "cancelled") {
			return st.Job
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := a.Status()
	if st.Job != nil {
		e.t.Fatalf("job did not finish: %+v", *st.Job)
	}
	e.t.Fatalf("job did not start")
	return nil
}

func (e *testEnv) startWindowsToUbuntu(file string) *agent.JobSnapshot {
	e.t.Helper()
	src := filepath.Join(e.winSrc, file)
	prev := ""
	if st := e.win.Status(); st.Job != nil {
		prev = st.Job.ID
	}
	if err := e.win.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		e.t.Fatalf("StartTransfer: %v", err)
	}
	return e.waitJob(e.win, prev, 90*time.Second)
}

// waitTransferDone waits for the operation-level outcome. A failed attempt
// with an active automatic retry is not terminal.
func (e *testEnv) waitTransferDone(a *agent.Agent, prevID string, timeout time.Duration) *agent.JobSnapshot {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := a.Status()
		if st.Job != nil && st.Job.ID != prevID {
			switch st.Job.Status {
			case "completed", "cancelled":
				return st.Job
			case "failed":
				if st.Retry == nil {
					return st.Job
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := a.Status()
	if st.Job != nil {
		e.t.Fatalf("transfer did not finish: %+v retry=%+v", *st.Job, st.Retry)
	}
	e.t.Fatalf("transfer did not start: retry=%+v", st.Retry)
	return nil
}

func (e *testEnv) startWindowsToUbuntuAuto(file string) *agent.JobSnapshot {
	e.t.Helper()
	src := filepath.Join(e.winSrc, file)
	prev := ""
	if st := e.win.Status(); st.Job != nil {
		prev = st.Job.ID
	}
	if err := e.win.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		e.t.Fatalf("StartTransfer: %v", err)
	}
	return e.waitTransferDone(e.win, prev, 90*time.Second)
}

func (e *testEnv) startUbuntuToWindows(file string) *agent.JobSnapshot {
	e.t.Helper()
	src := filepath.Join(e.ubuSrc, file)
	prev := ""
	if st := e.win.Status(); st.Job != nil {
		prev = st.Job.ID
	}
	if err := e.win.StartTransfer(protocol.DirectionUbuntuToWin, []string{src}); err != nil {
		e.t.Fatalf("StartTransfer: %v", err)
	}
	return e.waitJob(e.win, prev, 90*time.Second)
}

func makeFile(t *testing.T, path string, size int) {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestP2PBothDirectionsAndListing(t *testing.T) {
	e := newEnv(t, false)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listing, err := e.win.ListRemote(ctx, "")
	if err != nil {
		t.Fatalf("ListRemote: %v", err)
	}
	if listing.Path == "" || len(listing.Entries) == 0 {
		t.Fatalf("unexpected remote listing: %+v", listing)
	}

	name := "win-to-ubuntu.bin"
	src := filepath.Join(e.winSrc, name)
	makeFile(t, src, 11<<20)
	job := e.startWindowsToUbuntu(name)
	if job.Status != "completed" {
		t.Fatalf("windows->ubuntu job: %+v", *job)
	}
	if job.Mode != "p2p" {
		t.Fatalf("expected p2p mode, got %q (warning %q, err %q)", job.Mode, job.Warning, job.Error)
	}
	if got, want := fileSHA(t, filepath.Join(e.ubuRecv, name)), fileSHA(t, src); got != want {
		t.Fatalf("windows->ubuntu hash mismatch")
	}

	name2 := "ubuntu-to-win.bin"
	src2 := filepath.Join(e.ubuSrc, name2)
	makeFile(t, src2, 2<<20)
	job2 := e.startUbuntuToWindows(name2)
	if job2.Status != "completed" {
		t.Fatalf("ubuntu->windows job: %+v", *job2)
	}
	if job2.Mode != "p2p" {
		t.Fatalf("expected p2p mode, got %q (warning %q, err %q)", job2.Mode, job2.Warning, job2.Error)
	}
	if got, want := fileSHA(t, filepath.Join(e.winRecv, name2)), fileSHA(t, src2); got != want {
		t.Fatalf("ubuntu->windows hash mismatch")
	}
}

func TestRelayEscalatesAfterP2PFailuresWhenAllowed(t *testing.T) {
	e := newEnvOptions(t, envOptions{allowRelay: true, disableUDP: true, p2pTimeout: 1})
	name := "relay.bin"
	src := filepath.Join(e.winSrc, name)
	makeFile(t, src, 3<<20)
	job := e.startWindowsToUbuntuAuto(name)
	if job.Status != "completed" {
		t.Fatalf("relay job: %+v", *job)
	}
	if job.Mode != "relay" || job.Warning == "" {
		t.Fatalf("expected relay mode and warning, got mode=%q warning=%q", job.Mode, job.Warning)
	}
	if got, want := fileSHA(t, filepath.Join(e.ubuRecv, name)), fileSHA(t, src); got != want {
		t.Fatalf("relay hash mismatch")
	}
	if !strings.Contains(e.srvLogs.String(), "relay paired") {
		t.Fatalf("server did not observe a relay pairing")
	}
}

func TestNoRelayWhenUnchecked(t *testing.T) {
	e := newEnvOptions(t, envOptions{allowRelay: false, disableUDP: true, p2pTimeout: 1})
	name := "no-relay.bin"
	src := filepath.Join(e.winSrc, name)
	makeFile(t, src, 1<<20)
	prev := ""
	if st := e.win.Status(); st.Job != nil {
		prev = st.Job.ID
	}
	if err := e.win.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	var st agent.Status
	for {
		st = e.win.Status()
		if st.Retry != nil && st.Retry.P2PFailures >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("P2P failures were not retried: retry=%+v job=%+v", st.Retry, st.Job)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.Job == nil || st.Job.ID == prev {
		t.Fatalf("no job attempt observed: %+v", st.Job)
	}
	if st.Job.Status == "completed" || st.Job.Mode == "relay" {
		t.Fatalf("unchecked relay unexpectedly completed/relayed: %+v", *st.Job)
	}
	if strings.Contains(e.srvLogs.String(), "relay paired") {
		t.Fatalf("server paired a relay while allow_relay was false")
	}
	if err := e.win.CancelActiveTransfer(); err != nil {
		t.Fatal(err)
	}
	cancelled := e.waitTransferDone(e.win, prev, 20*time.Second)
	if cancelled.Status != "cancelled" {
		t.Fatalf("expected cancelled, got %+v", *cancelled)
	}
}

func TestEnableRelayWhileWaitingForRetry(t *testing.T) {
	e := newEnvOptions(t, envOptions{allowRelay: false, disableUDP: true, p2pTimeout: 1})
	name := "toggle-relay.bin"
	src := filepath.Join(e.winSrc, name)
	makeFile(t, src, 2<<20)
	prev := ""
	if st := e.win.Status(); st.Job != nil {
		prev = st.Job.ID
	}
	if err := e.win.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		st := e.win.Status()
		if st.Retry != nil && st.Retry.P2PFailures >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("P2P failures were not retried: retry=%+v", st.Retry)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := e.win.SetAllowRelay(true); err != nil {
		t.Fatal(err)
	}
	job := e.waitTransferDone(e.win, prev, 60*time.Second)
	if job.Status != "completed" || job.Mode != "relay" {
		t.Fatalf("expected relay completion after enabling, got %+v", *job)
	}
	if got, want := fileSHA(t, filepath.Join(e.ubuRecv, name)), fileSHA(t, src); got != want {
		t.Fatalf("hash mismatch")
	}
	prefs, err := os.ReadFile(filepath.Join(e.root, "win-state", "prefs.json"))
	if err != nil {
		t.Fatalf("prefs not persisted: %v", err)
	}
	if !strings.Contains(string(prefs), `"allow_relay": true`) {
		t.Fatalf("unexpected prefs: %s", prefs)
	}
}

func TestCancelAndResume(t *testing.T) {
	e := newEnv(t, false)
	name := "resume.bin"
	src := filepath.Join(e.winSrc, name)
	makeFile(t, src, 32<<20)

	prev := ""
	if st := e.win.Status(); st.Job != nil {
		prev = st.Job.ID
	}
	if err := e.win.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		t.Fatal(err)
	}
	// Wait until at least one full 10 MiB chunk has been acknowledged.
	deadline := time.Now().Add(30 * time.Second)
	for {
		st := e.win.Status()
		if st.Job != nil && st.Job.ID != prev && st.Job.BytesDone >= 1<<20 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("progress not observed: %+v", st.Job)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := e.win.CancelActiveTransfer(); err != nil {
		t.Fatal(err)
	}
	cancelled := e.waitJob(e.win, prev, 20*time.Second)
	if cancelled.Status != "cancelled" {
		t.Fatalf("expected cancelled, got %+v", *cancelled)
	}
	// The receiver must have durable partial state with a non-zero committed
	// offset before retry. This is what makes the next attempt a resume
	// rather than a transfer from zero.
	stateDir := filepath.Join(e.root, "ubu-state")
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	var partialOffset int64
	for _, de := range entries {
		if filepath.Ext(de.Name()) != ".json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(stateDir, de.Name()))
		if err != nil {
			continue
		}
		var st struct {
			SourceName string `json:"source_name"`
			Size       int64  `json:"size"`
			Received   int64  `json:"received"`
			ChunkSize  int64  `json:"chunk_size"`
			Completed  bool   `json:"completed"`
		}
		if json.Unmarshal(b, &st) != nil || st.SourceName != name {
			continue
		}
		if st.Completed {
			t.Fatalf("cancelled transfer unexpectedly marked completed")
		}
		if st.Received <= 0 || st.Received%protocol.ChunkSize != 0 || st.ChunkSize != protocol.ChunkSize {
			t.Fatalf("invalid persisted resume offset: %+v", st)
		}
		partialOffset = st.Received
	}
	if partialOffset == 0 {
		t.Fatalf("receiver did not persist a non-zero resume offset")
	}

	// Retry the same selection; the receiver resumes from the committed offset.
	prev = cancelled.ID
	if err := e.win.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		t.Fatal(err)
	}
	resumed := e.waitJob(e.win, prev, 90*time.Second)
	if resumed.Status != "completed" {
		t.Fatalf("resume job: %+v", *resumed)
	}
	if got, want := fileSHA(t, filepath.Join(e.ubuRecv, name)), fileSHA(t, src); got != want {
		t.Fatalf("resumed file hash mismatch")
	}
	tmpEntries, _ := os.ReadDir(filepath.Join(e.ubuRecv, ".p2p-tmp"))
	for _, de := range tmpEntries {
		t.Errorf("leftover temp file after completion: %s", de.Name())
	}
}

func TestZeroByteFile(t *testing.T) {
	e := newEnv(t, false)
	name := "zero.bin"
	src := filepath.Join(e.winSrc, name)
	if err := os.WriteFile(src, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	job := e.startWindowsToUbuntu(name)
	if job.Status != "completed" {
		t.Fatalf("zero-byte job: %+v", *job)
	}
	st, err := os.Stat(filepath.Join(e.ubuRecv, name))
	if err != nil || st.Size() != 0 {
		t.Fatalf("zero-byte destination: %v size=%v", err, st)
	}
}

func TestOnlyUbuntuToWin(t *testing.T) {
	e := newEnv(t, false)
	name := "reverse-only.bin"
	src := filepath.Join(e.ubuSrc, name)
	makeFile(t, src, 2<<20)
	job := e.startUbuntuToWindows(name)
	if job.Status != "completed" {
		t.Fatalf("reverse job: %+v", *job)
	}
	if job.Mode != "p2p" {
		t.Fatalf("reverse mode: %q", job.Mode)
	}
}
