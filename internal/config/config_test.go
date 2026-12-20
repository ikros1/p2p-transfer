package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeClientConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadClientRelayCompatibilityAndDefaults(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{
			name: "default off",
			body: `{"server_url":"ws://x","password":"p"}`,
			want: false,
		},
		{
			name: "legacy force_relay true allows fallback",
			body: `{"server_url":"ws://x","password":"p","force_relay":true}`,
			want: true,
		},
		{
			name: "explicit allow_relay false wins over force_relay",
			body: `{"server_url":"ws://x","password":"p","force_relay":true,"allow_relay":false}`,
			want: false,
		},
		{
			name: "explicit allow_relay true",
			body: `{"server_url":"ws://x","password":"p","allow_relay":true}`,
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadClient(writeClientConfig(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.RelayAllowed(); got != tc.want {
				t.Fatalf("RelayAllowed()=%v, want %v", got, tc.want)
			}
			if cfg.P2PKeepaliveSeconds != 5 || cfg.P2PIdleTimeoutSeconds != 20 {
				t.Fatalf("unexpected liveness defaults: %+v", cfg)
			}
			if cfg.P2PTimeoutSeconds != 12 {
				t.Fatalf("unexpected p2p timeout default: %d", cfg.P2PTimeoutSeconds)
			}
		})
	}
}

func TestLoadClientRejectsUnsafeLiveness(t *testing.T) {
	body := `{"server_url":"ws://x","password":"p","p2p_keepalive_seconds":10,"p2p_idle_timeout_seconds":20}`
	_, err := LoadClient(writeClientConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "at least 3x") {
		t.Fatalf("expected liveness validation error, got %v", err)
	}
}
