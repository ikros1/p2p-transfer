// Package config loads and validates JSON configuration for all three roles.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CertSync configures the server-side certificate watcher. SourceDir is the
// read-only source (for example a Baota certificate directory); the watcher
// copies a validated pair to the configured TLS paths.
type CertSync struct {
	SourceDir       string `json:"source_dir,omitempty"`
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
}

// Server is the public server configuration. Passwords are intentionally
// stored in plaintext because authentication is a challenge-response that
// must be verified with the shared secret. Restrict the file to mode 0600.
type Server struct {
	Listen          string    `json:"listen"`
	TLSCert         string    `json:"tls_cert"`
	TLSKey          string    `json:"tls_key"`
	WindowsPassword string    `json:"windows_password"`
	UbuntuPassword  string    `json:"ubuntu_password"`
	UDPListen       string    `json:"udp_listen"`
	UDPPublicHost   string    `json:"udp_public_host"`
	PublicHost      string    `json:"public_host,omitempty"`
	LogLevel        string    `json:"log_level"`
	LogFile         string    `json:"log_file,omitempty"`
	CertSync        *CertSync `json:"cert_sync,omitempty"`

	configDir string
}

// Client is shared by the Windows and Ubuntu clients. Role is fixed by the
// executable; the password field holds that client's own password.
type Client struct {
	ServerURL         string `json:"server_url"`
	Password          string `json:"password"`
	CACert            string `json:"ca_cert"`
	ReceiveDir        string `json:"receive_dir"`
	StateDir          string `json:"state_dir"`
	P2PTimeoutSeconds int    `json:"p2p_timeout_seconds"`
	// AllowRelay is the deployment default for whether the Windows client may
	// fall back to the public relay. The UI preference in state/prefs.json
	// overrides it at runtime. A nil value keeps backward compatibility with
	// the deprecated ForceRelay field and otherwise means false.
	AllowRelay *bool `json:"allow_relay,omitempty"`
	// ForceRelay is accepted only for older configs. It is no longer a
	// "always relay" switch; see RelayAllowed.
	ForceRelay            bool `json:"force_relay,omitempty"`
	P2PKeepaliveSeconds   int  `json:"p2p_keepalive_seconds,omitempty"`
	P2PIdleTimeoutSeconds int  `json:"p2p_idle_timeout_seconds,omitempty"`

	configDir  string
	configPath string
}

// RelayAllowed reports whether relay fallback is allowed by default. The
// Windows UI persists an explicit choice separately.
func (c *Client) RelayAllowed() bool {
	if c == nil {
		return false
	}
	if c.AllowRelay != nil {
		return *c.AllowRelay
	}
	return c.ForceRelay
}

func (s *Server) ConfigDir() string { return s.configDir }

func (c *Client) ConfigDir() string  { return c.configDir }
func (c *Client) ConfigPath() string { return c.configPath }

// LoadServer reads a server config. Relative TLS paths are resolved against
// the config file's directory. Empty listen/UDP/log fields use defaults.
func LoadServer(path string) (*Server, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("read server config: %w", err)
	}
	var cfg Server
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse server config: %w", err)
	}
	cfg.configDir = filepath.Dir(abs)
	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0:8080"
	}
	if cfg.UDPListen == "" {
		cfg.UDPListen = "0.0.0.0:3478"
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.LogFile != "" && !filepath.IsAbs(cfg.LogFile) {
		cfg.LogFile = filepath.Join(cfg.configDir, cfg.LogFile)
	}
	if cfg.CertSync != nil {
		if cfg.CertSync.SourceDir != "" && !filepath.IsAbs(cfg.CertSync.SourceDir) {
			cfg.CertSync.SourceDir = filepath.Join(cfg.configDir, cfg.CertSync.SourceDir)
		}
		if cfg.CertSync.IntervalSeconds <= 0 {
			cfg.CertSync.IntervalSeconds = 60
		}
		if cfg.CertSync.IntervalSeconds > 3600 {
			return nil, errors.New("cert_sync.interval_seconds too large")
		}
	}
	if cfg.TLSCert != "" && !filepath.IsAbs(cfg.TLSCert) {
		cfg.TLSCert = filepath.Join(cfg.configDir, cfg.TLSCert)
	}
	if cfg.TLSKey != "" && !filepath.IsAbs(cfg.TLSKey) {
		cfg.TLSKey = filepath.Join(cfg.configDir, cfg.TLSKey)
	}
	if strings.TrimSpace(cfg.WindowsPassword) == "" || strings.TrimSpace(cfg.UbuntuPassword) == "" {
		return nil, errors.New("windows_password and ubuntu_password are required")
	}
	if cfg.WindowsPassword == cfg.UbuntuPassword {
		return nil, errors.New("windows_password and ubuntu_password must differ")
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, errors.New("tls_cert and tls_key must be set together")
	}
	return &cfg, nil
}

// LoadClient reads a client config and applies defaults. It also creates no
// directories; the agent does that at startup.
func LoadClient(path string) (*Client, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("read client config: %w", err)
	}
	var cfg Client
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	cfg.configDir = filepath.Dir(abs)
	cfg.configPath = abs
	if strings.TrimSpace(cfg.ServerURL) == "" {
		return nil, errors.New("server_url is required")
	}
	if strings.TrimSpace(cfg.Password) == "" {
		return nil, errors.New("password is required")
	}
	home, _ := os.UserHomeDir()
	if cfg.ReceiveDir == "" {
		cfg.ReceiveDir = filepath.Join(home, "Downloads", "P2PTransfer")
	}
	if cfg.StateDir == "" {
		cfg.StateDir = filepath.Join(home, ".p2p-transfer")
	}
	cfg.ReceiveDir = resolve(cfg.configDir, cfg.ReceiveDir)
	cfg.StateDir = resolve(cfg.configDir, cfg.StateDir)
	if cfg.CACert != "" {
		cfg.CACert = resolve(cfg.configDir, cfg.CACert)
	}
	if cfg.P2PTimeoutSeconds <= 0 {
		cfg.P2PTimeoutSeconds = 12
	}
	if cfg.P2PTimeoutSeconds > 300 {
		return nil, errors.New("p2p_timeout_seconds too large")
	}
	if cfg.P2PKeepaliveSeconds <= 0 {
		cfg.P2PKeepaliveSeconds = 5
	}
	if cfg.P2PKeepaliveSeconds > 60 {
		return nil, errors.New("p2p_keepalive_seconds too large")
	}
	if cfg.P2PIdleTimeoutSeconds <= 0 {
		cfg.P2PIdleTimeoutSeconds = 20
	}
	if cfg.P2PIdleTimeoutSeconds > 600 {
		return nil, errors.New("p2p_idle_timeout_seconds too large")
	}
	if cfg.P2PIdleTimeoutSeconds < 3*cfg.P2PKeepaliveSeconds {
		return nil, errors.New("p2p_idle_timeout_seconds must be at least 3x p2p_keepalive_seconds")
	}
	return &cfg, nil
}

func resolve(base, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

// DefaultConfigPath returns "config.json" next to the current executable if
// the caller did not pass -config.
func DefaultConfigPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "config.json"
	}
	return filepath.Join(filepath.Dir(exe), "config.json")
}
