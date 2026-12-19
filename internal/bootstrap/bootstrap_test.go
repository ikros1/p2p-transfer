package bootstrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"p2p-transfer/internal/config"
)

func newSelfSignedCert(t *testing.T, host string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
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
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = encodeKey(t, key)
	return certPEM, keyPEM
}

func newCA(t *testing.T, host string, notBefore, notAfter time.Time) (caPEM, leafPEM, leafKeyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "test-private-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	return caPEM, leafPEM, encodeKey(t, leafKey)
}

func encodeKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func newEmptyKey(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return encodeKey(t, key)
}

func writeDummyBundle(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		LinuxManagerName:  "linux-manager-binary",
		WindowsClientName: "windows-gui-binary",
		ServerBinaryPath:  "server-binary",
		UbuntuClientPath:  "ubuntu-client-binary",
	} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func newBundle(t *testing.T, parentName, certHost string, notBefore, notAfter time.Time) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), parentName, "p2p-transfer")
	writeDummyBundle(t, root)
	writeCert(t, root, certHost, notBefore, notAfter)
	return root
}

func writeCert(t *testing.T, root, host string, notBefore, notAfter time.Time) {
	t.Helper()
	certPEM, keyPEM := newSelfSignedCert(t, host, notBefore, notAfter)
	writePEMFiles(t, root, certPEM, keyPEM)
}

func writePEMFiles(t *testing.T, root string, certPEM, keyPEM []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "certs", "fullchain.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "certs", "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func testWindow() (time.Time, time.Time) {
	now := time.Now()
	return now.Add(-time.Hour), now.Add(24 * time.Hour)
}

func readServerConfig(t *testing.T, root string) *config.Server {
	t.Helper()
	cfg, err := config.LoadServer(filepath.Join(root, "configs", "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func readClientConfig(t *testing.T, pkg string) *config.Client {
	t.Helper()
	cfg, err := config.LoadClient(filepath.Join(pkg, "client.json"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSetRootInfersHostFromParentDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "p2p.ikaros.love", "p2p-transfer")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	project, err := SetRoot(root, SetRootOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if project.PublicHost != "p2p.ikaros.love" {
		t.Fatalf("public host = %q", project.PublicHost)
	}
	if project.Listen != "0.0.0.0:8443" || project.UDPListen != "0.0.0.0:3478" {
		t.Fatalf("listen defaults = %q %q", project.Listen, project.UDPListen)
	}
	loaded, err := LoadProject(root)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Root != root {
		t.Fatalf("root = %q, want %q", loaded.Root, root)
	}
}

func TestInitGeneratesServerAndRolePackages(t *testing.T) {
	nb, na := testWindow()
	root := newBundle(t, "p2p.example.test", "p2p.example.test", nb, na)
	if _, err := SetRoot(root, SetRootOptions{}); err != nil {
		t.Fatal(err)
	}
	res, err := Init(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.PublicHost != "p2p.example.test" {
		t.Fatalf("host = %q", res.PublicHost)
	}
	if res.ServerURL != "https://p2p.example.test:8443" {
		t.Fatalf("server URL = %q", res.ServerURL)
	}

	srv := readServerConfig(t, root)
	if srv.WindowsPassword == "" || srv.UbuntuPassword == "" || srv.WindowsPassword == srv.UbuntuPassword {
		t.Fatal("role passwords were not generated distinctly")
	}
	if len(srv.WindowsPassword) != 64 || len(srv.UbuntuPassword) != 64 {
		t.Fatalf("password lengths = %d/%d", len(srv.WindowsPassword), len(srv.UbuntuPassword))
	}
	if !filepath.IsAbs(srv.TLSCert) || !filepath.IsAbs(srv.TLSKey) {
		t.Fatalf("TLS paths are not absolute: %q %q", srv.TLSCert, srv.TLSKey)
	}
	if srv.UDPPublicHost != "p2p.example.test" {
		t.Fatalf("udp public host = %q", srv.UDPPublicHost)
	}

	winPkg := filepath.Join(root, "clients", "windows", "p2p-transfer")
	ubuPkg := filepath.Join(root, "clients", "ubuntu", "p2p-transfer")
	win := readClientConfig(t, winPkg)
	ubu := readClientConfig(t, ubuPkg)
	if win.Password != srv.WindowsPassword || ubu.Password != srv.UbuntuPassword {
		t.Fatal("client passwords do not match their server role")
	}
	if win.Password == ubu.Password {
		t.Fatal("client packages share a password")
	}
	for _, cfg := range []*config.Client{win, ubu} {
		if cfg.ServerURL != res.ServerURL {
			t.Fatalf("client URL = %q", cfg.ServerURL)
		}
		if cfg.CACert == "" {
			t.Fatal("self-signed certificate should be copied as client CA")
		}
		if cfg.ReceiveDir != filepath.Join(filepath.Dir(cfg.ConfigPath()), "received") {
			t.Fatalf("receive dir = %q", cfg.ReceiveDir)
		}
		if cfg.StateDir != filepath.Join(filepath.Dir(cfg.ConfigPath()), "state") {
			t.Fatalf("state dir = %q", cfg.StateDir)
		}
		if _, err := os.Stat(cfg.CACert); err != nil {
			t.Fatalf("client CA: %v", err)
		}
	}

	for _, want := range []string{
		filepath.Join(winPkg, "p2p-transfer.exe"),
		filepath.Join(winPkg, "client.json"),
		filepath.Join(winPkg, "certs", "ca.pem"),
		filepath.Join(ubuPkg, "p2p-transfer"),
		filepath.Join(ubuPkg, "bin", "p2p-ubuntu"),
		filepath.Join(ubuPkg, "client.json"),
		filepath.Join(root, "clients", "README.md"),
	} {
		if _, err := os.Stat(want); err != nil {
			t.Fatalf("expected generated file %s: %v", want, err)
		}
	}

	assertPackageSecrets(t, winPkg, srv.UbuntuPassword, srv.WindowsPassword)
	assertPackageSecrets(t, ubuPkg, srv.WindowsPassword, srv.UbuntuPassword)
	assertNoServerSecrets(t, winPkg)
	assertNoServerSecrets(t, ubuPkg)
}

func assertPackageSecrets(t *testing.T, pkg, otherPassword, ownPassword string) {
	t.Helper()
	err := filepath.WalkDir(pkg, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), otherPassword) {
			t.Errorf("%s contains the other role password", path)
		}
		if !strings.Contains(string(b), ownPassword) && filepath.Base(path) == "client.json" {
			t.Errorf("%s does not contain its own role password", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func assertNoServerSecrets(t *testing.T, pkg string) {
	t.Helper()
	err := filepath.WalkDir(pkg, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch filepath.Base(path) {
		case "server.json", "privkey.pem":
			t.Errorf("client package contains server secret file %s", path)
		}
		if strings.Contains(filepath.ToSlash(path), "/certs/fullchain.pem") {
			t.Errorf("client package contains full server chain %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInitRefusesOverwriteUnlessForced(t *testing.T) {
	nb, na := testWindow()
	root := newBundle(t, "p2p.example.test", "p2p.example.test", nb, na)
	if _, err := SetRoot(root, SetRootOptions{}); err != nil {
		t.Fatal(err)
	}
	first, err := Init(root, false)
	if err != nil {
		t.Fatal(err)
	}
	before := readServerConfig(t, root)
	if _, err := Init(root, false); err == nil {
		t.Fatal("second init should require -force")
	}
	second, err := Init(root, true)
	if err != nil {
		t.Fatal(err)
	}
	after := readServerConfig(t, root)
	if before.WindowsPassword == after.WindowsPassword || before.UbuntuPassword == after.UbuntuPassword {
		t.Fatal("force init did not rotate role passwords")
	}
	if _, err := os.Stat(second.ServerConfig); err != nil {
		t.Fatal(err)
	}
	if first.WindowsPackage != second.WindowsPackage {
		t.Fatalf("package path changed: %q -> %q", first.WindowsPackage, second.WindowsPackage)
	}
}

func TestInitRejectsMissingCertificate(t *testing.T) {
	root := filepath.Join(t.TempDir(), "p2p.example.test", "p2p-transfer")
	writeDummyBundle(t, root)
	if _, err := SetRoot(root, SetRootOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(root, false); err == nil || !strings.Contains(err.Error(), "missing certs/fullchain.pem") {
		t.Fatalf("err = %v", err)
	}
}

func TestInitRejectsHostnameMismatch(t *testing.T) {
	nb, na := testWindow()
	root := newBundle(t, "p2p.example.test", "other.example.test", nb, na)
	if _, err := SetRoot(root, SetRootOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(root, false); err == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("err = %v", err)
	}
}

func TestInitRejectsMismatchedKey(t *testing.T) {
	nb, na := testWindow()
	root := newBundle(t, "p2p.example.test", "p2p.example.test", nb, na)
	if _, err := SetRoot(root, SetRootOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "certs", "privkey.pem"), newEmptyKey(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(root, false); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("err = %v", err)
	}
}

func TestInitRejectsExpiredCertificate(t *testing.T) {
	now := time.Now()
	root := newBundle(t, "p2p.example.test", "p2p.example.test", now.Add(-2*time.Hour), now.Add(-time.Hour))
	if _, err := SetRoot(root, SetRootOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(root, false); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("err = %v", err)
	}
}

func TestInitDerivesHostFromCertificateWhenProjectHostIsEmpty(t *testing.T) {
	nb, na := testWindow()
	root := newBundle(t, "wwwroot", "derived.example.test", nb, na)
	project, err := SetRoot(root, SetRootOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if project.PublicHost != "" {
		t.Fatalf("expected empty host for non-domain parent, got %q", project.PublicHost)
	}
	res, err := Init(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.PublicHost != "derived.example.test" {
		t.Fatalf("derived host = %q", res.PublicHost)
	}
	updated, err := LoadProject(root)
	if err != nil {
		t.Fatal(err)
	}
	if updated.PublicHost != "derived.example.test" {
		t.Fatalf("project host was not written back: %q", updated.PublicHost)
	}
}

func TestInitSyncsCertificateFromBaotaSource(t *testing.T) {
	nb, na := testWindow()
	root := filepath.Join(t.TempDir(), "p2p.example.test", "p2p-transfer")
	writeDummyBundle(t, root)
	source := filepath.Join(t.TempDir(), "baota-cert")
	if err := os.MkdirAll(source, 0o755); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := newSelfSignedCert(t, "p2p.example.test", nb, na)
	if err := os.WriteFile(filepath.Join(source, "fullchain.pem"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SetRoot(root, SetRootOptions{CertSource: source}); err != nil {
		t.Fatal(err)
	}
	res, err := Init(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.CertSource != source {
		t.Fatalf("result source = %q, want %q", res.CertSource, source)
	}
	srv := readServerConfig(t, root)
	if srv.CertSync == nil || srv.CertSync.SourceDir != source || srv.CertSync.IntervalSeconds != 60 {
		t.Fatalf("server cert_sync = %+v", srv.CertSync)
	}
	if srv.LogFile == "" || !filepath.IsAbs(srv.LogFile) {
		t.Fatalf("server log file = %q", srv.LogFile)
	}
	if srv.PublicHost != "p2p.example.test" {
		t.Fatalf("server public_host = %q", srv.PublicHost)
	}
	got, err := os.ReadFile(filepath.Join(root, "certs", "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(certPEM) {
		t.Fatal("project cert was not synchronized from source")
	}
	project, err := LoadProject(root)
	if err != nil {
		t.Fatal(err)
	}
	if project.CertSourceDir != source || project.CertSyncSeconds != 60 {
		t.Fatalf("project cert source = %+v", project)
	}
}

func TestInitFailsWhenConfiguredCertSourceIsMissing(t *testing.T) {
	nb, na := testWindow()
	root := newBundle(t, "p2p.example.test", "p2p.example.test", nb, na)
	source := filepath.Join(t.TempDir(), "missing-source")
	if _, err := SetRoot(root, SetRootOptions{CertSource: source}); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(root, false); err == nil || !strings.Contains(err.Error(), "sync cert source") {
		t.Fatalf("err = %v", err)
	}
}

func TestInitUsesProvidedPrivateCA(t *testing.T) {
	nb, na := testWindow()
	root := newBundle(t, "p2p.example.test", "p2p.example.test", nb, na)
	caPEM, leafPEM, leafKeyPEM := newCA(t, "p2p.example.test", nb, na)
	writePEMFiles(t, root, leafPEM, leafKeyPEM)
	if err := os.WriteFile(filepath.Join(root, "certs", "ca.pem"), caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SetRoot(root, SetRootOptions{}); err != nil {
		t.Fatal(err)
	}
	res, err := Init(root, false)
	if err != nil {
		t.Fatal(err)
	}
	if !res.CAIncluded {
		t.Fatal("init should include the provided CA")
	}
	win := readClientConfig(t, filepath.Join(root, "clients", "windows", "p2p-transfer"))
	if win.CACert == "" {
		t.Fatal("client CA was not configured")
	}
	got, err := os.ReadFile(win.CACert)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(caPEM) {
		t.Fatal("client package CA does not match certs/ca.pem")
	}
}
