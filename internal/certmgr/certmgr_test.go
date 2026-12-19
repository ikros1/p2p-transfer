package certmgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func makeCert(t *testing.T, host string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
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

func writePairFiles(t *testing.T, dir string, certPEM, keyPEM []byte) {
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

func managerOptions(source, certPath, keyPath, host string) Options {
	return Options{
		CertPath:   certPath,
		KeyPath:    keyPath,
		SourceDir:  source,
		PublicHost: host,
		Interval:   time.Hour,
		Logger:     testLogger(),
	}
}

func TestManagerSyncsSourceAndHotReloads(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	dest := filepath.Join(root, "dest")
	host := "p2p.example.test"
	now := time.Now()
	firstCert, firstKey := makeCert(t, host, now.Add(-time.Hour), now.Add(24*time.Hour))
	writePairFiles(t, source, firstCert, firstKey)

	certPath := filepath.Join(dest, "fullchain.pem")
	keyPath := filepath.Join(dest, "privkey.pem")
	updates := 0
	opts := managerOptions(source, certPath, keyPath, host)
	opts.OnUpdate = func(Update) { updates++ }
	m, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoadInitial(); err != nil {
		t.Fatal(err)
	}
	cur, ok := m.Current()
	if !ok || !cur.NotAfter.Equal(now.Add(24*time.Hour).Truncate(time.Second)) {
		t.Fatalf("initial cert = %+v, ok=%v", cur, ok)
	}
	if updates != 0 {
		t.Fatalf("initial load invoked OnUpdate %d times", updates)
	}
	if _, err := m.GetCertificate(&tls.ClientHelloInfo{}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(certPath)
	if err != nil || string(got) != string(firstCert) {
		t.Fatalf("destination cert not synced: %v", err)
	}

	secondCert, secondKey := makeCert(t, host, now.Add(-time.Hour), now.Add(48*time.Hour))
	writePairFiles(t, source, secondCert, secondKey)
	changed, err := m.SyncNow()
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("sync did not report a change")
	}
	cur, _ = m.Current()
	if !cur.NotAfter.Equal(now.Add(48 * time.Hour).Truncate(time.Second)) {
		t.Fatalf("new cert not active: %s", cur.NotAfter)
	}
	if updates != 1 {
		t.Fatalf("OnUpdate count = %d, want 1", updates)
	}
	got, err = os.ReadFile(certPath)
	if err != nil || string(got) != string(secondCert) {
		t.Fatalf("destination cert not replaced: %v", err)
	}
}

func TestManagerKeepsLastGoodWhenSourceIsInvalid(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	dest := filepath.Join(root, "dest")
	host := "p2p.example.test"
	now := time.Now()
	goodCert, goodKey := makeCert(t, host, now.Add(-time.Hour), now.Add(24*time.Hour))
	writePairFiles(t, source, goodCert, goodKey)
	certPath := filepath.Join(dest, "fullchain.pem")
	keyPath := filepath.Join(dest, "privkey.pem")
	m, err := New(managerOptions(source, certPath, keyPath, host))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoadInitial(); err != nil {
		t.Fatal(err)
	}
	// Replace the certificate but leave the old key: the source pair is invalid.
	badCert, _ := makeCert(t, host, now.Add(-time.Hour), now.Add(48*time.Hour))
	if err := os.WriteFile(filepath.Join(source, "fullchain.pem"), badCert, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SyncNow(); err == nil {
		t.Fatal("invalid source pair was accepted")
	}
	cur, _ := m.Current()
	if cur.Leaf == nil || !cur.NotAfter.Equal(now.Add(24*time.Hour).Truncate(time.Second)) {
		t.Fatalf("last good certificate was lost: %+v", cur)
	}
	got, _ := os.ReadFile(certPath)
	if string(got) != string(goodCert) {
		t.Fatal("destination certificate was modified by an invalid source")
	}
}

func TestManagerLocalModeReloads(t *testing.T) {
	root := t.TempDir()
	host := "p2p.example.test"
	now := time.Now()
	certPath := filepath.Join(root, "fullchain.pem")
	keyPath := filepath.Join(root, "privkey.pem")
	firstCert, firstKey := makeCert(t, host, now.Add(-time.Hour), now.Add(24*time.Hour))
	writePairFiles(t, root, firstCert, firstKey)
	m, err := New(managerOptions("", certPath, keyPath, host))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.LoadInitial(); err != nil {
		t.Fatal(err)
	}
	secondCert, secondKey := makeCert(t, host, now.Add(-time.Hour), now.Add(48*time.Hour))
	writePairFiles(t, root, secondCert, secondKey)
	changed, err := m.SyncNow()
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("local cert change was not detected")
	}
	cur, _ := m.Current()
	if !cur.NotAfter.Equal(now.Add(48 * time.Hour).Truncate(time.Second)) {
		t.Fatalf("local reload did not take effect: %s", cur.NotAfter)
	}
}

func TestSyncSourceRejectsWrongHost(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	now := time.Now()
	certPEM, keyPEM := makeCert(t, "other.example.test", now.Add(-time.Hour), now.Add(24*time.Hour))
	writePairFiles(t, source, certPEM, keyPEM)
	_, err := SyncSource(source, filepath.Join(root, "fullchain.pem"), filepath.Join(root, "privkey.pem"), "p2p.example.test")
	if err == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("err = %v", err)
	}
}

func TestSyncOptionalCA(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.MkdirAll(source, 0o755); err != nil {
		t.Fatal(err)
	}
	caPEM := []byte("test-ca")
	if err := os.WriteFile(filepath.Join(source, "ca.pem"), caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "certs", "ca.pem")
	changed, err := SyncOptionalCA(source, dst)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("CA was not copied")
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(caPEM) {
		t.Fatal("copied CA differs")
	}
}
