package logx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotatingFileRotatesAndRetainsBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.log")
	rw, err := openRotatingFile(path, 15, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Close()
	for i := 0; i < 3; i++ {
		if _, err := rw.Write([]byte("0123456789")); err != nil {
			t.Fatal(err)
		}
	}
	// Three 10-byte writes with a 15-byte limit: the second and third writes
	// each rotate, producing .1 and .2 backups.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "0123456789" {
		t.Fatalf("current log = %q", b)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("missing .1 backup: %v", err)
	}
	if _, err := os.Stat(path + ".2"); err != nil {
		t.Fatalf("missing .2 backup: %v", err)
	}
}

func TestNewWithFileWritesEvents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "logs", "server.log")
	log, closer, err := NewWithFile("info", path)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("EVENT", "role", "windows", "ip", "192.0.2.10")
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "msg=EVENT") || !strings.Contains(string(b), "role=windows") {
		t.Fatalf("log file = %q", b)
	}
}

func TestNewWithFileEmptyPathIsStderrOnly(t *testing.T) {
	log, closer, err := NewWithFile("info", "")
	if err != nil {
		t.Fatal(err)
	}
	if log == nil || closer == nil {
		t.Fatal("nil logger or closer")
	}
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}
}
