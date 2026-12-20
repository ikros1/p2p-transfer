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
	if err := a.SetAllowRelay(true); err != nil {
		t.Fatal(err)
	}
	if !a.Status().AllowRelay {
		t.Fatal("runtime relay preference not updated")
	}
	got, ok, err := loadAllowRelayPref(dir)
	if err != nil || !ok || !got {
		t.Fatalf("preference not persisted: value=%v present=%v err=%v", got, ok, err)
	}
	if err := a.SetAllowRelay(false); err != nil {
		t.Fatal(err)
	}
	got, ok, err = loadAllowRelayPref(dir)
	if err != nil || !ok || got {
		t.Fatalf("preference not cleared: value=%v present=%v err=%v", got, ok, err)
	}
}

func TestAllowRelayPreferenceIgnoresMissingAndRejectsCorrupt(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := loadAllowRelayPref(dir); err != nil || ok {
		t.Fatalf("missing prefs must be absent without error: ok=%v err=%v", ok, err)
	}
	if err := os.WriteFile(filepath.Join(dir, prefsFileName), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadAllowRelayPref(dir); err == nil {
		t.Fatal("corrupt prefs should return an error")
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
