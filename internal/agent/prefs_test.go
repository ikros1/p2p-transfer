package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

func TestAllowRelayPreferencePersistence(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Client{StateDir: dir}
	a, err := New(cfg, protocol.RoleWindows, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if a.Status().AllowRelay {
		t.Fatal("relay must default to disabled")
	}
	if a.Status().ChunkDelayMS != protocol.DefaultChunkDelayMS {
		t.Fatalf("chunk delay default = %d, want %d", a.Status().ChunkDelayMS, protocol.DefaultChunkDelayMS)
	}
	if err := a.SetAllowRelay(true); err != nil {
		t.Fatal(err)
	}
	if !a.Status().AllowRelay {
		t.Fatal("runtime relay preference not updated")
	}
	prefs, err := loadUIPrefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.AllowRelay == nil || !*prefs.AllowRelay {
		t.Fatalf("allow_relay not persisted: %+v", prefs)
	}
	if prefs.ChunkDelayMS == nil || *prefs.ChunkDelayMS != protocol.DefaultChunkDelayMS {
		t.Fatalf("saving allow_relay lost chunk delay: %+v", prefs)
	}
	if err := a.SetAllowRelay(false); err != nil {
		t.Fatal(err)
	}
	prefs, err = loadUIPrefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.AllowRelay == nil || *prefs.AllowRelay {
		t.Fatalf("allow_relay not cleared: %+v", prefs)
	}
}

func TestChunkDelayPreferencePersistence(t *testing.T) {
	dir := t.TempDir()
	a, err := New(&config.Client{StateDir: dir}, protocol.RoleWindows, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetChunkDelayMS(0); err != nil {
		t.Fatal(err)
	}
	prefs, err := loadUIPrefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.ChunkDelayMS == nil || *prefs.ChunkDelayMS != 0 {
		t.Fatalf("explicit zero delay not persisted: %+v", prefs)
	}
	if err := a.SetAllowRelay(true); err != nil {
		t.Fatal(err)
	}
	prefs, err = loadUIPrefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.ChunkDelayMS == nil || *prefs.ChunkDelayMS != 0 {
		t.Fatalf("saving allow_relay lost zero chunk delay: %+v", prefs)
	}
	if prefs.AllowRelay == nil || !*prefs.AllowRelay {
		t.Fatalf("allow_relay not persisted with delay: %+v", prefs)
	}
	if err := a.SetChunkDelayMS(250); err != nil {
		t.Fatal(err)
	}
	if got := a.Status().ChunkDelayMS; got != 250 {
		t.Fatalf("runtime chunk delay = %d, want 250", got)
	}
	prefs, err = loadUIPrefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.ChunkDelayMS == nil || *prefs.ChunkDelayMS != 250 {
		t.Fatalf("chunk delay not persisted: %+v", prefs)
	}
	if prefs.AllowRelay == nil || !*prefs.AllowRelay {
		t.Fatalf("saving chunk delay lost allow_relay: %+v", prefs)
	}

	for _, invalid := range []int{-1, protocol.MaxChunkDelayMS + 1} {
		if err := a.SetChunkDelayMS(invalid); err == nil {
			t.Fatalf("SetChunkDelayMS(%d) unexpectedly succeeded", invalid)
		}
		if got := a.Status().ChunkDelayMS; got != 250 {
			t.Fatalf("invalid value changed runtime delay: got %d", got)
		}
	}
	prefs, err = loadUIPrefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.ChunkDelayMS == nil || *prefs.ChunkDelayMS != 250 {
		t.Fatalf("invalid value overwrote persisted delay: %+v", prefs)
	}
}

func TestUIPrefsMissingLegacyAndInvalid(t *testing.T) {
	dir := t.TempDir()
	prefs, err := loadUIPrefs(dir)
	if err != nil || prefs.AllowRelay != nil || prefs.ChunkDelayMS != nil {
		t.Fatalf("missing prefs should be empty: %+v err=%v", prefs, err)
	}

	// A prefs file written before chunk pacing existed must still load.
	if err := os.WriteFile(filepath.Join(dir, prefsFileName), []byte(`{"allow_relay":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	prefs, err = loadUIPrefs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.AllowRelay == nil || !*prefs.AllowRelay || prefs.ChunkDelayMS != nil {
		t.Fatalf("legacy prefs not read correctly: %+v", prefs)
	}

	if err := os.WriteFile(filepath.Join(dir, prefsFileName), []byte(`{"chunk_delay_ms":-1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadUIPrefs(dir); err == nil {
		t.Fatal("negative chunk delay should be rejected")
	}
	if err := os.WriteFile(filepath.Join(dir, prefsFileName), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadUIPrefs(dir); err == nil {
		t.Fatal("corrupt prefs should return an error")
	}
}

func TestStartLoadsUIPreferences(t *testing.T) {
	dir := t.TempDir()
	allow := true
	delay := 320
	if err := saveUIPrefs(dir, uiPrefs{AllowRelay: &allow, ChunkDelayMS: &delay}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Client{
		ServerURL:             "https://127.0.0.1:1",
		Password:              "test-password",
		ReceiveDir:            t.TempDir(),
		StateDir:              dir,
		P2PKeepaliveSeconds:   5,
		P2PIdleTimeoutSeconds: 20,
	}
	a, err := New(cfg, protocol.RoleWindows, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	st := a.Status()
	if !st.AllowRelay || st.ChunkDelayMS != 320 {
		t.Fatalf("Start did not apply saved prefs: allow=%v delay=%d", st.AllowRelay, st.ChunkDelayMS)
	}
}

func TestSetAllowRelayWhileRelayJobActiveAbortsIt(t *testing.T) {
	a := &Agent{cfg: &config.Client{StateDir: t.TempDir()}, log: testLogger()}
	j := &job{a: a, ID: "relay-job", Direction: protocol.DirectionWinToUbuntu, useRelay: true}
	j.ctx, j.cancel = context.WithCancel(context.Background())
	a.active = j
	if err := a.SetAllowRelay(false); err != nil {
		t.Fatal(err)
	}
	j.mu.Lock()
	status, reason, class := j.cancelStatus, j.cancelReason, j.cancelClass
	j.mu.Unlock()
	if status != statusFailed || class == "" || reason == "" {
		t.Fatalf("relay job was not aborted with a retryable class: status=%q class=%q reason=%q", status, class, reason)
	}
}
