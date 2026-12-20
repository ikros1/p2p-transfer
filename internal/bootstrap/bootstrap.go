// Package bootstrap implements the server-side, one-time setup flow for the
// p2p-transfer deployment bundle.
package bootstrap

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"p2p-transfer/internal/certmgr"
	"p2p-transfer/internal/config"
)

const (
	ProjectConfigPath = "configs/project.json"
	ServerConfigPath  = "configs/server.json"
	CertPath          = "certs/fullchain.pem"
	KeyPath           = "certs/privkey.pem"
	OptionalCAPath    = "certs/ca.pem"
	ClientConfigName  = "client.json"
	LinuxManagerName  = "p2p-transfer"
	WindowsClientName = "p2p-transfer.exe"
	UbuntuClientPath  = "bin/p2p-ubuntu"
	ServerBinaryPath  = "bin/p2p-server"
)

const (
	defaultListen  = 8443
	defaultUDPPort = 3478
)

// ProjectConfig is the absolute-location and public-addressing description
// written by `p2p-transfer set-root`.
type ProjectConfig struct {
	Root            string `json:"root"`
	PublicHost      string `json:"public_host"`
	Listen          string `json:"listen"`
	UDPListen       string `json:"udp_listen"`
	CertSourceDir   string `json:"cert_source_dir,omitempty"`
	CertSyncSeconds int    `json:"cert_sync_seconds,omitempty"`
}

// SetRootOptions overrides defaults used by SetRoot.
type SetRootOptions struct {
	Domain          string
	Port            int
	UDPPort         int
	CertSource      string
	CertSyncSeconds int
}

// Result describes the generated files. It deliberately contains no secrets.
type Result struct {
	Root           string
	PublicHost     string
	ServerURL      string
	ServerConfig   string
	WindowsPackage string
	UbuntuPackage  string
	CAIncluded     bool
	Rotated        bool
	CertSource     string
	LogFile        string
}

// SetRoot writes the project's absolute location and public addressing
// settings to configs/project.json. The domain is taken from opts, the
// existing project config, or the parent directory name (for example
// /www/wwwroot/p2p.ikaros.love/p2p-transfer -> p2p.ikaros.love).
func SetRoot(root string, opts SetRootOptions) (ProjectConfig, error) {
	absRoot, err := absoluteRoot(root)
	if err != nil {
		return ProjectConfig{}, err
	}
	existing, err := LoadProject(absRoot)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ProjectConfig{}, err
	}

	host := strings.TrimSpace(opts.Domain)
	if host == "" {
		host = existing.PublicHost
	}
	if host == "" {
		host = inferHostFromRoot(absRoot)
	}
	if host != "" {
		normalized, ok := normalizeHost(host, false)
		if !ok {
			return ProjectConfig{}, fmt.Errorf("invalid public host %q", host)
		}
		host = normalized
	}

	port, err := portOrDefault(opts.Port, existing.Listen, defaultListen)
	if err != nil {
		return ProjectConfig{}, err
	}
	udpPort, err := portOrDefault(opts.UDPPort, existing.UDPListen, defaultUDPPort)
	if err != nil {
		return ProjectConfig{}, err
	}

	certSource := strings.TrimSpace(opts.CertSource)
	if certSource == "" {
		certSource = existing.CertSourceDir
	}
	if certSource == "" && host != "" {
		certSource = detectCertSourceDir(host)
	}
	if certSource != "" {
		absSource, err := filepath.Abs(certSource)
		if err != nil {
			return ProjectConfig{}, err
		}
		certSource = filepath.Clean(absSource)
	}
	syncSeconds := opts.CertSyncSeconds
	if syncSeconds <= 0 {
		syncSeconds = existing.CertSyncSeconds
	}
	if syncSeconds <= 0 {
		syncSeconds = int(certmgr.DefaultInterval / time.Second)
	}
	if syncSeconds > 3600 {
		return ProjectConfig{}, errors.New("cert sync interval must be at most 3600 seconds")
	}

	project := ProjectConfig{
		Root:            absRoot,
		PublicHost:      host,
		Listen:          net.JoinHostPort("0.0.0.0", strconv.Itoa(port)),
		UDPListen:       net.JoinHostPort("0.0.0.0", strconv.Itoa(udpPort)),
		CertSourceDir:   certSource,
		CertSyncSeconds: syncSeconds,
	}
	if err := writeProject(absRoot, project); err != nil {
		return ProjectConfig{}, err
	}
	return project, nil
}

// LoadProject reads configs/project.json beneath root.
func LoadProject(root string) (ProjectConfig, error) {
	path := filepath.Join(root, filepath.FromSlash(ProjectConfigPath))
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ProjectConfig{}, fmt.Errorf("read %s: %w", ProjectConfigPath, os.ErrNotExist)
		}
		return ProjectConfig{}, err
	}
	var p ProjectConfig
	if err := json.Unmarshal(b, &p); err != nil {
		return ProjectConfig{}, fmt.Errorf("parse %s: %w", ProjectConfigPath, err)
	}
	return p, nil
}

// Init validates the supplied TLS certificate and generates the server config,
// role passwords, and two independent client packages. The current config
// bundle must already contain the Linux manager, Windows client, and the two
// Linux role binaries.
func Init(root string, force bool) (Result, error) {
	absRoot, err := absoluteRoot(root)
	if err != nil {
		return Result{}, err
	}
	project, err := LoadProject(absRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{}, errors.New("configs/project.json not found; run `p2p-transfer set-root` first")
		}
		return Result{}, fmt.Errorf("load project config: %w", err)
	}
	if project.Root == "" {
		return Result{}, errors.New("configs/project.json has no root; run `p2p-transfer set-root` first")
	}
	if !samePath(project.Root, absRoot) {
		return Result{}, fmt.Errorf("project config root is %s, but current directory is %s; run `p2p-transfer set-root` again", project.Root, absRoot)
	}

	serverConfigPath := filepath.Join(absRoot, filepath.FromSlash(ServerConfigPath))
	windowsPackage := filepath.Join(absRoot, "clients", "windows", "p2p-transfer")
	ubuntuPackage := filepath.Join(absRoot, "clients", "ubuntu", "p2p-transfer")
	existing, err := existingOutputs(serverConfigPath, windowsPackage, ubuntuPackage)
	if err != nil {
		return Result{}, err
	}
	if existing && !force {
		return Result{}, errors.New("server config or client packages already exist; pass -force to regenerate and rotate the passwords")
	}

	for _, rel := range []string{LinuxManagerName, WindowsClientName, ServerBinaryPath, UbuntuClientPath} {
		p := filepath.Join(absRoot, filepath.FromSlash(rel))
		if st, err := os.Stat(p); err != nil {
			return Result{}, fmt.Errorf("required bundle file %s is missing: %w", rel, err)
		} else if st.IsDir() {
			return Result{}, fmt.Errorf("required bundle file %s is a directory", rel)
		}
	}

	projectDirty := false
	if project.CertSyncSeconds <= 0 {
		project.CertSyncSeconds = int(certmgr.DefaultInterval / time.Second)
		projectDirty = true
	}
	if project.CertSourceDir == "" && project.PublicHost != "" {
		if detected := detectCertSourceDir(project.PublicHost); detected != "" {
			project.CertSourceDir = detected
			projectDirty = true
		}
	}
	if project.CertSourceDir != "" && !filepath.IsAbs(project.CertSourceDir) {
		absSource, err := filepath.Abs(project.CertSourceDir)
		if err != nil {
			return Result{}, err
		}
		project.CertSourceDir = absSource
		projectDirty = true
	}
	certAbs := filepath.Join(absRoot, filepath.FromSlash(CertPath))
	keyAbs := filepath.Join(absRoot, filepath.FromSlash(KeyPath))
	if project.CertSourceDir != "" {
		if _, err := certmgr.SyncSource(project.CertSourceDir, certAbs, keyAbs, project.PublicHost); err != nil {
			return Result{}, fmt.Errorf("sync cert source %s: %w", project.CertSourceDir, err)
		}
		if _, err := certmgr.SyncOptionalCA(project.CertSourceDir, filepath.Join(absRoot, filepath.FromSlash(OptionalCAPath))); err != nil {
			return Result{}, fmt.Errorf("sync CA from %s: %w", project.CertSourceDir, err)
		}
	}
	if projectDirty {
		if err := writeProject(absRoot, project); err != nil {
			return Result{}, err
		}
	}

	certPEM, keyPEM, err := readCertificateFiles(absRoot)
	if err != nil {
		return Result{}, err
	}
	cert, err := validateCertificate(absRoot, certPEM, keyPEM, project.PublicHost)
	if err != nil {
		return Result{}, err
	}
	host := cert.Host
	if host == "" {
		return Result{}, errors.New("could not determine a public host from project config or certificate")
	}
	if project.PublicHost == "" {
		project.PublicHost = host
		if err := writeProject(absRoot, project); err != nil {
			return Result{}, err
		}
	}

	port, err := listenPort(project.Listen)
	if err != nil {
		return Result{}, fmt.Errorf("invalid listen address %q: %w", project.Listen, err)
	}
	serverURL := buildServerURL(host, port)

	winPassword, err := randomPassword()
	if err != nil {
		return Result{}, err
	}
	ubuntuPassword, err := randomPassword()
	if err != nil {
		return Result{}, err
	}
	if winPassword == ubuntuPassword {
		return Result{}, errors.New("generated role passwords unexpectedly match")
	}

	clientCA := cert.ClientCA
	logFile := filepath.Join(absRoot, "logs", "server.log")
	serverCfg := config.Server{
		Listen:          project.Listen,
		TLSCert:         certAbs,
		TLSKey:          keyAbs,
		WindowsPassword: winPassword,
		UbuntuPassword:  ubuntuPassword,
		UDPListen:       project.UDPListen,
		UDPPublicHost:   host,
		PublicHost:      host,
		LogLevel:        "info",
		LogFile:         logFile,
	}
	if project.CertSourceDir != "" {
		serverCfg.CertSync = &config.CertSync{
			SourceDir:       project.CertSourceDir,
			IntervalSeconds: project.CertSyncSeconds,
		}
	}
	serverJSON, err := json.MarshalIndent(serverCfg, "", "  ")
	if err != nil {
		return Result{}, err
	}
	serverJSON = append(serverJSON, '\n')

	clientsDir := filepath.Join(absRoot, "clients")
	if err := os.MkdirAll(clientsDir, 0o700); err != nil {
		return Result{}, err
	}
	staging, err := os.MkdirTemp(clientsDir, ".init-*")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(staging)

	winStage := filepath.Join(staging, "windows", "p2p-transfer")
	ubuStage := filepath.Join(staging, "ubuntu", "p2p-transfer")
	if err := buildWindowsPackage(winStage, absRoot, serverURL, winPassword, clientCA); err != nil {
		return Result{}, err
	}
	if err := buildUbuntuPackage(ubuStage, absRoot, serverURL, ubuntuPassword, clientCA); err != nil {
		return Result{}, err
	}

	// Existing generated artifacts are replaced only after the new packages
	// have been built successfully.
	if force {
		if err := removePath(serverConfigPath); err != nil {
			return Result{}, err
		}
		if err := removePath(windowsPackage); err != nil {
			return Result{}, err
		}
		if err := removePath(ubuntuPackage); err != nil {
			return Result{}, err
		}
	}
	for _, pair := range [][2]string{
		{filepath.Join(staging, "windows", "p2p-transfer"), windowsPackage},
		{filepath.Join(staging, "ubuntu", "p2p-transfer"), ubuntuPackage},
	} {
		if err := os.MkdirAll(filepath.Dir(pair[1]), 0o700); err != nil {
			return Result{}, err
		}
		if err := os.Rename(pair[0], pair[1]); err != nil {
			return Result{}, fmt.Errorf("install client package: %w", err)
		}
	}
	if err := writeFileAtomic(serverConfigPath, serverJSON, 0o600); err != nil {
		return Result{}, fmt.Errorf("write server config: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(clientsDir, "README.md"), []byte(clientPackagesReadme), 0o644); err != nil {
		return Result{}, err
	}
	if err := os.MkdirAll(filepath.Join(absRoot, "logs"), 0o750); err != nil {
		return Result{}, err
	}

	return Result{
		Root:           absRoot,
		PublicHost:     host,
		ServerURL:      serverURL,
		ServerConfig:   serverConfigPath,
		WindowsPackage: windowsPackage,
		UbuntuPackage:  ubuntuPackage,
		CAIncluded:     clientCA != nil,
		Rotated:        existing,
		CertSource:     project.CertSourceDir,
		LogFile:        logFile,
	}, nil
}

type validatedCert struct {
	Host     string
	ClientCA []byte // PEM to ship with clients, or nil for a public CA.
}

func readCertificateFiles(root string) ([]byte, []byte, error) {
	certPEM, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(CertPath)))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("missing %s; put the certificate chain and private key into certs/", CertPath)
		}
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(KeyPath)))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("missing %s; put the certificate chain and private key into certs/", KeyPath)
		}
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func validateCertificate(root string, certPEM, keyPEM []byte, publicHost string) (validatedCert, error) {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return validatedCert{}, fmt.Errorf("certificate/private key mismatch: %w", err)
	}
	leaf, intermediates, err := parseChain(certPEM)
	if err != nil {
		return validatedCert{}, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return validatedCert{}, fmt.Errorf("certificate is not valid before %s", leaf.NotBefore.Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return validatedCert{}, fmt.Errorf("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))
	}

	host := strings.TrimSpace(publicHost)
	if host == "" {
		host = hostFromCertificate(leaf)
		if host == "" {
			return validatedCert{}, errors.New("project has no public_host and certificate has no usable DNS/IP SAN or common name")
		}
	}
	normalized, ok := normalizeHost(host, false)
	if !ok {
		return validatedCert{}, fmt.Errorf("invalid public host %q", host)
	}
	host = normalized
	if err := leaf.VerifyHostname(host); err != nil {
		return validatedCert{}, fmt.Errorf("certificate does not cover %q: %w", host, err)
	}

	rootCertPEM, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(OptionalCAPath)))
	hasCA := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return validatedCert{}, err
	}
	if hasCA {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(rootCertPEM) {
			return validatedCert{}, errors.New("certs/ca.pem contains no usable certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range intermediates {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       host,
			Roots:         roots,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			CurrentTime:   now,
		}); err != nil {
			return validatedCert{}, fmt.Errorf("certificate does not chain to certs/ca.pem: %w", err)
		}
		return validatedCert{Host: host, ClientCA: rootCertPEM}, nil
	}

	if isSelfSigned(leaf) {
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
		return validatedCert{Host: host, ClientCA: ca}, nil
	}

	inter := x509.NewCertPool()
	for _, c := range intermediates {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime:   now,
	}); err != nil {
		return validatedCert{}, fmt.Errorf("certificate chain is not trusted by the system; if it uses a private CA, put the CA certificate in certs/ca.pem: %w", err)
	}
	return validatedCert{Host: host}, nil
}

func parseChain(certPEM []byte) (*x509.Certificate, []*x509.Certificate, error) {
	var leaf *x509.Certificate
	var intermediates []*x509.Certificate
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse certificate: %w", err)
		}
		if leaf == nil {
			leaf = c
		} else {
			intermediates = append(intermediates, c)
		}
	}
	if leaf == nil {
		return nil, nil, errors.New("fullchain.pem contains no certificate")
	}
	return leaf, intermediates, nil
}

func hostFromCertificate(leaf *x509.Certificate) string {
	if len(leaf.DNSNames) > 0 {
		return leaf.DNSNames[0]
	}
	if len(leaf.IPAddresses) > 0 {
		return leaf.IPAddresses[0].String()
	}
	return strings.TrimSpace(leaf.Subject.CommonName)
}

func isSelfSigned(leaf *x509.Certificate) bool {
	if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return false
	}
	return leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
}

func buildWindowsPackage(dir, root, serverURL, password string, clientCA []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(root, WindowsClientName), filepath.Join(dir, WindowsClientName), 0o755); err != nil {
		return err
	}
	if err := writeClientConfig(filepath.Join(dir, ClientConfigName), serverURL, password, clientCA != nil); err != nil {
		return err
	}
	if err := writeClientCA(dir, clientCA); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "README.md"), []byte(windowsReadme(serverURL)), 0o644)
}

func buildUbuntuPackage(dir, root, serverURL, password string, clientCA []byte) error {
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0o700); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(root, LinuxManagerName), filepath.Join(dir, LinuxManagerName), 0o755); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(root, filepath.FromSlash(UbuntuClientPath)), filepath.Join(dir, filepath.FromSlash(UbuntuClientPath)), 0o755); err != nil {
		return err
	}
	if err := writeClientConfig(filepath.Join(dir, ClientConfigName), serverURL, password, clientCA != nil); err != nil {
		return err
	}
	if err := writeClientCA(dir, clientCA); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "README.md"), []byte(ubuntuReadme(serverURL)), 0o644)
}

func writeClientConfig(path, serverURL, password string, withCA bool) error {
	allowRelay := false
	cfg := config.Client{
		ServerURL:             serverURL,
		Password:              password,
		ReceiveDir:            "received",
		StateDir:              "state",
		P2PTimeoutSeconds:     12,
		AllowRelay:            &allowRelay,
		P2PKeepaliveSeconds:   5,
		P2PIdleTimeoutSeconds: 20,
	}
	if withCA {
		cfg.CACert = filepath.ToSlash(OptionalCAPath)
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeFileAtomic(path, b, 0o600)
}

func writeClientCA(dir string, ca []byte) error {
	if len(ca) == 0 {
		return nil
	}
	return writeFileAtomic(filepath.Join(dir, filepath.FromSlash(OptionalCAPath)), ca, 0o644)
}

const clientPackagesReadme = `# 客户端包

这两个目录由服务端初始化生成：

- windows/p2p-transfer：发给 Windows 端，运行 p2p-transfer.exe client。
- ubuntu/p2p-transfer：发给 Ubuntu 端，运行 ./p2p-transfer client。

两个包都只包含对应角色的密码。不要把服务器根目录整体发给客户端，
因为其中有 configs/server.json、certs/privkey.pem 和两个角色的密码。

请通过宝塔文件管理器、SCP 等受控渠道下载客户端包，不要把本目录放在公开 URL 下。
`

func windowsReadme(serverURL string) string {
	return fmt.Sprintf(`# P2P 文件传输 - Windows 客户端

本包由服务端初始化生成，只包含 Windows 角色的密码和配置。
请勿上传到公开网站或发给无关人员。

服务器：%s

启动：

    p2p-transfer.exe client

也可以直接双击 p2p-transfer.exe。配置在 client.json。
接收文件在 received/，断点状态在 state/；整个目录需要当前用户可写。

打洞或 P2P 链路中断后客户端会自动重试并从断点续传。
“公网流量转发”复选框默认不勾选：此时只允许 P2P，不会经公网服务器转发；
勾选后，同一任务累计两次 P2P 尝试失败后才会改用公网中继。勾选状态保存在 state/prefs.json。
`, serverURL)
}

func ubuntuReadme(serverURL string) string {
	return fmt.Sprintf(`# P2P 文件传输 - Ubuntu 客户端

本包由服务端初始化生成，只包含 Ubuntu 角色的密码和配置。
请勿上传到公开网站或发给无关人员。

服务器：%s

启动：

    ./p2p-transfer client

配置在 client.json。接收文件在 received/，断点状态在 state/；
整个目录需要运行用户可写。需要连接的真实文件目录由该用户权限决定。
`, serverURL)
}

func randomPassword() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate role password: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func inferHostFromRoot(root string) string {
	parent := filepath.Base(filepath.Dir(root))
	host, ok := normalizeHost(parent, true)
	if !ok {
		return ""
	}
	return host
}

// detectCertSourceDir returns the standard Baota certificate directory for a
// host when it already contains a usable certificate/key pair.
func detectCertSourceDir(host string) string {
	dir := filepath.Join("/www/server/panel/vhost/cert", host)
	for _, certName := range []string{"fullchain.pem", "cert.pem", "public.pem"} {
		for _, keyName := range []string{"privkey.pem", "key.pem"} {
			if fileExistsForBootstrap(filepath.Join(dir, certName)) && fileExistsForBootstrap(filepath.Join(dir, keyName)) {
				return dir
			}
		}
	}
	return ""
}

func fileExistsForBootstrap(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// normalizeHost accepts an IPv4/IPv6 address or a DNS hostname. It rejects
// schemes, ports, paths, and credential-bearing input. requireDot is used when
// inferring a public domain from a directory name, so folders such as
// "wwwroot" are not mistaken for hostnames.
func normalizeHost(s string, requireDot bool) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.ContainsAny(s, "/\\@") || strings.Contains(s, "://") {
		return "", false
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), true
	}
	if len(s) > 253 || strings.Contains(s, ":") {
		return "", false
	}
	if requireDot && !strings.Contains(s, ".") {
		return "", false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return "", false
		}
	}
	return strings.ToLower(s), true
}

func portOrDefault(requested int, existingListen string, fallback int) (int, error) {
	if requested != 0 {
		if requested < 1 || requested > 65535 {
			return 0, fmt.Errorf("port %d must be between 1 and 65535", requested)
		}
		return requested, nil
	}
	if p, err := listenPort(existingListen); err == nil {
		n, err := strconv.Atoi(p)
		if err == nil && n >= 1 && n <= 65535 {
			return n, nil
		}
	}
	return fallback, nil
}

func listenPort(listen string) (string, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid port %q", port)
	}
	return port, nil
}

func buildServerURL(host, port string) string {
	if port == "443" {
		if strings.Contains(host, ":") {
			return "https://[" + host + "]"
		}
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
}

func absoluteRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	st, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("project root %s: %w", abs, err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("project root %s is not a directory", abs)
	}
	return abs, nil
}

func samePath(a, b string) bool {
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func existingOutputs(paths ...string) (bool, error) {
	for _, p := range paths {
		_, err := os.Lstat(p)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}

func removePath(path string) error {
	err := os.RemoveAll(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, b, mode)
}

func writeProject(root string, project ProjectConfig) error {
	b, err := json.MarshalIndent(project, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeFileAtomic(filepath.Join(root, filepath.FromSlash(ProjectConfigPath)), b, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		// Windows does not replace an existing file with Rename. The files
		// are generated artifacts, so removing the target before the retry is
		// safe once the replacement bytes are fully written.
		if err2 := os.Remove(path); err2 == nil {
			if err3 := os.Rename(tmp, path); err3 == nil {
				return nil
			}
		}
		return err
	}
	return nil
}
