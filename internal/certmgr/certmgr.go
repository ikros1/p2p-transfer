// Package certmgr keeps the server certificate usable across renewals. It
// copies a certificate pair from an external source (typically a Baota
// certificate directory) into the project cert paths, validates it, and makes
// the current TLS certificate available through tls.Config.GetCertificate so
// renewals do not require restarting the server.
package certmgr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const DefaultInterval = 60 * time.Second

// Options controls a Manager.
type Options struct {
	CertPath   string
	KeyPath    string
	SourceDir  string
	PublicHost string
	Interval   time.Duration
	Logger     *slog.Logger
	OnUpdate   func(Update)
}

// Update is the certificate data passed to OnUpdate after a successful change.
type Update struct {
	Cert      tls.Certificate
	Leaf      *x509.Certificate
	CertPEM   []byte
	Source    string
	NotAfter  time.Time
	ChangedAt time.Time
}

type state struct {
	cert    tls.Certificate
	leaf    *x509.Certificate
	certPEM []byte
	keyPEM  []byte
	source  string
}

// Manager owns the active certificate and optional source watcher.
type Manager struct {
	opts Options
	log  *slog.Logger

	mu      sync.RWMutex
	current *state
	lastErr string
}

// New creates a certificate manager. Call LoadInitial before serving TLS and
// Watch to keep it synchronized.
func New(opts Options) (*Manager, error) {
	if opts.CertPath == "" || opts.KeyPath == "" {
		return nil, errors.New("cert and key paths are required")
	}
	if opts.Interval <= 0 {
		opts.Interval = DefaultInterval
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return &Manager{opts: opts, log: opts.Logger}, nil
}

// LoadInitial loads the source certificate if configured, otherwise the local
// certificate pair. It does not invoke OnUpdate.
func (m *Manager) LoadInitial() error {
	if m.opts.SourceDir != "" {
		st, err := m.readSource()
		if err == nil {
			if werr := writePair(m.opts.CertPath, m.opts.KeyPath, st.certPEM, st.keyPEM); werr != nil {
				m.log.Warn("certificate sync failed", "source", m.opts.SourceDir, "err", werr)
			} else {
				m.setCurrent(st)
				m.logCertificate("certificate loaded", st)
				return nil
			}
		} else {
			m.log.Warn("certificate source unavailable, using local copy", "source", m.opts.SourceDir, "err", err)
		}
	}
	st, err := readLocal(m.opts.CertPath, m.opts.KeyPath, m.opts.PublicHost, time.Now())
	if err != nil {
		return fmt.Errorf("no usable TLS certificate: %w", err)
	}
	m.setCurrent(st)
	m.logCertificate("certificate loaded", st)
	return nil
}

// Watch checks for certificate changes until ctx is cancelled. It updates the
// in-memory certificate on change and invokes OnUpdate.
func (m *Manager) Watch(ctx context.Context) {
	ticker := time.NewTicker(m.opts.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := m.SyncNow(); err != nil {
				m.logSyncError(err)
			} else {
				m.clearSyncError()
			}
		}
	}
}

// SyncNow performs one synchronization pass. It returns true when the active
// in-memory certificate changed. It also copies a changed source pair into the
// project cert paths.
func (m *Manager) SyncNow() (bool, error) {
	now := time.Now()
	var (
		st  *state
		err error
	)
	if m.opts.SourceDir != "" {
		st, err = m.readSource()
		if err != nil {
			return false, err
		}
		if werr := writePairIfChanged(m.opts.CertPath, m.opts.KeyPath, st.certPEM, st.keyPEM); werr != nil {
			return false, werr
		}
	} else {
		st, err = readLocal(m.opts.CertPath, m.opts.KeyPath, m.opts.PublicHost, now)
		if err != nil {
			return false, err
		}
	}

	m.mu.Lock()
	same := m.current != nil && bytes.Equal(m.current.certPEM, st.certPEM) && bytes.Equal(m.current.keyPEM, st.keyPEM)
	if !same {
		m.current = st
	}
	m.mu.Unlock()
	if same {
		return false, nil
	}
	m.logCertificate("certificate updated", st)
	if m.opts.OnUpdate != nil {
		m.opts.OnUpdate(Update{
			Cert:      st.cert,
			Leaf:      st.leaf,
			CertPEM:   append([]byte(nil), st.certPEM...),
			Source:    st.source,
			NotAfter:  st.leaf.NotAfter,
			ChangedAt: now,
		})
	}
	return true, nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return nil, errors.New("no active TLS certificate")
	}
	cert := m.current.cert
	return &cert, nil
}

// Current returns the active certificate data, if any.
func (m *Manager) Current() (Update, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == nil {
		return Update{}, false
	}
	return Update{
		Cert:     m.current.cert,
		Leaf:     m.current.leaf,
		CertPEM:  append([]byte(nil), m.current.certPEM...),
		Source:   m.current.source,
		NotAfter: m.current.leaf.NotAfter,
	}, true
}

func (m *Manager) readSource() (*state, error) {
	return loadSource(m.opts.SourceDir, m.opts.PublicHost, time.Now())
}

// SyncSource validates a source directory and copies the pair into the
// project cert paths. It is used by the initializer so that a configured
// Baota source is authoritative during setup.
func SyncSource(sourceDir, certPath, keyPath, host string) (bool, error) {
	if sourceDir == "" {
		return false, errors.New("certificate source directory is empty")
	}
	st, err := loadSource(sourceDir, host, time.Now())
	if err != nil {
		return false, err
	}
	oldCert, _ := os.ReadFile(certPath)
	oldKey, _ := os.ReadFile(keyPath)
	changed := !bytes.Equal(oldCert, st.certPEM) || !bytes.Equal(oldKey, st.keyPEM)
	if changed {
		if err := writePair(certPath, keyPath, st.certPEM, st.keyPEM); err != nil {
			return false, err
		}
	}
	return changed, nil
}

// SyncOptionalCA copies ca.pem from the source directory when present. It
// does not remove a locally supplied CA file.
func SyncOptionalCA(sourceDir, destCAPath string) (bool, error) {
	if sourceDir == "" {
		return false, nil
	}
	src := filepath.Join(sourceDir, "ca.pem")
	b, err := os.ReadFile(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	old, _ := os.ReadFile(destCAPath)
	if bytes.Equal(old, b) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(destCAPath), 0o700); err != nil {
		return false, err
	}
	if err := writeFileAtomic(destCAPath, b, 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func loadSource(sourceDir, host string, now time.Time) (*state, error) {
	certFile := firstExisting(sourceDir, "fullchain.pem", "cert.pem", "public.pem")
	keyFile := firstExisting(sourceDir, "privkey.pem", "key.pem")
	if certFile == "" {
		return nil, fmt.Errorf("no certificate file in %s (expected fullchain.pem or cert.pem)", sourceDir)
	}
	if keyFile == "" {
		return nil, fmt.Errorf("no private key file in %s (expected privkey.pem or key.pem)", sourceDir)
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	return parsePair(certPEM, keyPEM, host, now, sourceDir)
}

func readLocal(certPath, keyPath, host string, now time.Time) (*state, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	return parsePair(certPEM, keyPEM, host, now, "local")
}

func parsePair(certPEM, keyPEM []byte, host string, now time.Time, source string) (*state, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse cert/key: %w", err)
	}
	leaf, err := firstCertificate(certPEM)
	if err != nil {
		return nil, err
	}
	if now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("certificate not valid before %s", leaf.NotBefore.Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))
	}
	if host != "" {
		if err := leaf.VerifyHostname(host); err != nil {
			return nil, fmt.Errorf("certificate does not cover %s: %w", host, err)
		}
	}
	return &state{cert: pair, leaf: leaf, certPEM: certPEM, keyPEM: keyPEM, source: source}, nil
}

func firstCertificate(certPEM []byte) (*x509.Certificate, error) {
	rest := certPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
	return nil, errors.New("no certificate found")
}

func firstExisting(dir string, names ...string) string {
	for _, name := range names {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (m *Manager) setCurrent(st *state) {
	m.mu.Lock()
	m.current = st
	m.mu.Unlock()
}

func (m *Manager) logCertificate(msg string, st *state) {
	if st == nil || st.leaf == nil {
		return
	}
	fp := sha256.Sum256(st.leaf.Raw)
	m.log.Info(msg, "source", st.source, "not_after", st.leaf.NotAfter.Format(time.RFC3339), "fingerprint", hex.EncodeToString(fp[:8]))
	if time.Until(st.leaf.NotAfter) < 7*24*time.Hour {
		m.log.Warn("certificate expires soon", "not_after", st.leaf.NotAfter.Format(time.RFC3339), "source", st.source)
	}
}

func (m *Manager) logSyncError(err error) {
	msg := err.Error()
	m.mu.Lock()
	last := m.lastErr
	m.lastErr = msg
	m.mu.Unlock()
	if msg != last {
		m.log.Warn("certificate sync error", "source", m.opts.SourceDir, "err", err)
	}
}

func (m *Manager) clearSyncError() {
	m.mu.Lock()
	m.lastErr = ""
	m.mu.Unlock()
}

func writePairIfChanged(certPath, keyPath string, certPEM, keyPEM []byte) error {
	oldCert, _ := os.ReadFile(certPath)
	oldKey, _ := os.ReadFile(keyPath)
	if bytes.Equal(oldCert, certPEM) && bytes.Equal(oldKey, keyPEM) {
		return nil
	}
	return writePair(certPath, keyPath, certPEM, keyPEM)
}

func writePair(certPath, keyPath string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return err
	}
	if err := writeFileAtomic(certPath, certPEM, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".cert-*")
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
		if err2 := os.Remove(path); err2 == nil {
			if err3 := os.Rename(tmp, path); err3 == nil {
				return nil
			}
		}
		return err
	}
	return nil
}
