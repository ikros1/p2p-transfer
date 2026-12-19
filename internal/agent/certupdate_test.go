package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

func certUpdateTestCert(t *testing.T, host string) (certPEM []byte, leaf *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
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
	leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, leaf
}

func TestVerifyServerCertificateUpdate(t *testing.T) {
	dir := t.TempDir()
	certPEM, leaf := certUpdateTestCert(t, "p2p.example.test")
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Client{ServerURL: "https://p2p.example.test:8443", CACert: caPath}
	got, err := verifyServerCertificate(cfg, string(certPEM), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !got.NotAfter.Equal(leaf.NotAfter) {
		t.Fatalf("verified leaf NotAfter = %s", got.NotAfter)
	}

	wrongPEM, _ := certUpdateTestCert(t, "other.example.test")
	if _, err := verifyServerCertificate(cfg, string(wrongPEM), time.Now()); err == nil {
		t.Fatal("certificate for another host was accepted")
	}
}

func TestHandleServerCertUpdateLogsAndRejectsMismatch(t *testing.T) {
	dir := t.TempDir()
	certPEM, leaf := certUpdateTestCert(t, "p2p.example.test")
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a := &Agent{
		cfg: &config.Client{ServerURL: "https://p2p.example.test:8443", CACert: caPath},
		log: log,
	}
	data, _ := json.Marshal(protocol.ServerCertUpdateData{CertPEM: string(certPEM), NotAfter: leaf.NotAfter.Unix()})
	a.handleServerCertUpdate(protocol.Envelope{Type: protocol.TypeServerCertUpdate, Data: data})
	if !strings.Contains(buf.String(), "server certificate update received") {
		t.Fatalf("log = %q", buf.String())
	}

	buf.Reset()
	data, _ = json.Marshal(protocol.ServerCertUpdateData{CertPEM: string(certPEM), NotAfter: leaf.NotAfter.Unix() + 1})
	a.handleServerCertUpdate(protocol.Envelope{Type: protocol.TypeServerCertUpdate, Data: data})
	if !strings.Contains(buf.String(), "validity mismatch") {
		t.Fatalf("log = %q", buf.String())
	}
}
