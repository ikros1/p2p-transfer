package agent

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

func (a *Agent) handleServerCertUpdate(env protocol.Envelope) {
	var data protocol.ServerCertUpdateData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		a.log.Warn("server certificate update: invalid payload", "err", err)
		return
	}
	leaf, err := verifyServerCertificate(a.cfg, data.CertPEM, time.Now())
	if err != nil {
		a.log.Warn("server certificate update rejected", "err", err)
		return
	}
	if data.NotAfter != 0 && leaf.NotAfter.Unix() != data.NotAfter {
		a.log.Warn("server certificate update: validity mismatch", "advertised", data.NotAfter, "actual", leaf.NotAfter.Unix())
		return
	}
	a.log.Info("server certificate update received", "not_after", leaf.NotAfter.Format(time.RFC3339))
}

// verifyServerCertificate verifies a pushed chain against the same trust roots
// used for normal TLS. The push is informational; it never changes those roots.
func verifyServerCertificate(cfg *config.Client, certPEM string, now time.Time) (*x509.Certificate, error) {
	u, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return nil, fmt.Errorf("parse server_url: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("server_url has no host")
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if cfg.CACert != "" {
		b, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read ca_cert: %w", err)
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("ca_cert contains no usable certificates")
		}
	}
	leaf, intermediates, err := parseCertificateChainPEM([]byte(certPEM))
	if err != nil {
		return nil, err
	}
	interPool := x509.NewCertPool()
	for _, cert := range intermediates {
		interPool.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: interPool,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CurrentTime:   now,
	}); err != nil {
		return nil, fmt.Errorf("server certificate chain rejected: %w", err)
	}
	return leaf, nil
}

func parseCertificateChainPEM(data []byte) (*x509.Certificate, []*x509.Certificate, error) {
	var leaf *x509.Certificate
	var intermediates []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse pushed certificate: %w", err)
		}
		if leaf == nil {
			leaf = cert
		} else {
			intermediates = append(intermediates, cert)
		}
	}
	if leaf == nil {
		return nil, nil, errors.New("pushed certificate chain is empty")
	}
	return leaf, intermediates, nil
}
