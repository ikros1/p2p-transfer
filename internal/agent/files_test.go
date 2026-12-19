package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"p2p-transfer/internal/protocol"
)

func TestSanitizeFilename(t *testing.T) {
	cases := []struct {
		in      string
		windows bool
		want    string
	}{
		{"normal.txt", true, "normal.txt"},
		{"a<b>c:d\"e|f?g*h.txt", true, "a_b_c_d_e_f_g_h.txt"},
		{"../../etc/passwd", true, ".._.._etc_passwd"},
		{"CON", true, "_CON"},
		{"con.txt", true, "_con.txt"},
		{"COM7.log", true, "_COM7.log"},
		{"trailing. ", true, "trailing"},
		{"...", true, "file"},
		{"a\x00b\x01c", true, "abc"},
		{"valid:linux*name.txt", false, "valid:linux*name.txt"},
		{"a/b\\c", false, "a_b_c"},
		{"", true, "file"},
	}
	for _, tc := range cases {
		got := sanitizeFilename(tc.in, tc.windows)
		if got != tc.want {
			t.Errorf("sanitizeFilename(%q, %v) = %q, want %q", tc.in, tc.windows, got, tc.want)
		}
		if strings.ContainsAny(got, "/\\") {
			t.Errorf("sanitized name still contains a path separator: %q", got)
		}
	}
}

func TestUniqueDest(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.txt", "a (1).txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := uniqueDest(dir, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "a (2).txt" {
		t.Fatalf("uniqueDest returned %q", got)
	}
	// Dotfiles keep their full name as the stem, not an empty stem.
	if err := os.WriteFile(filepath.Join(dir, ".bashrc"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err = uniqueDest(dir, ".bashrc")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != ".bashrc (1)" {
		t.Fatalf("uniqueDest dotfile returned %q", got)
	}
}

func TestFileIDChangesWithMetadata(t *testing.T) {
	a := fileID(protocol.RoleWindows, `C:\x\a.bin`, 10, 100)
	b := fileID(protocol.RoleWindows, `C:\x\a.bin`, 11, 100)
	c := fileID(protocol.RoleWindows, `C:\x\a.bin`, 10, 101)
	d := fileID(protocol.RoleUbuntu, `C:\x\a.bin`, 10, 100)
	if a == b || a == c || a == d {
		t.Fatalf("file id did not change with identity inputs")
	}
	if len(a) != 64 {
		t.Fatalf("file id length %d", len(a))
	}
}

func TestListDirHidesTempAndSortsDirsFirst(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".p2p-tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "zeta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte("bb"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "A.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	listing, err := listDir(dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.Entries) != 3 {
		t.Fatalf("entries=%d, want 3: %+v", len(listing.Entries), listing.Entries)
	}
	if !listing.Entries[0].IsDir || listing.Entries[0].Name != "zeta" {
		t.Fatalf("directory not first: %+v", listing.Entries)
	}
	if listing.Entries[1].Name != "A.txt" || listing.Entries[2].Name != "b.txt" {
		t.Fatalf("files not case-insensitively sorted: %+v", listing.Entries)
	}
	for _, e := range listing.Entries {
		if e.Name == ".p2p-tmp" {
			t.Fatalf("internal temp directory was listed")
		}
	}
}
