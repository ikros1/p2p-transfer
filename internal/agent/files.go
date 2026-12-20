package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"p2p-transfer/internal/protocol"
)

// listDir reads one directory for browsing. path=="" selects home. The
// internal .p2p-tmp directory is hidden to avoid accidental selection.
func listDir(path, home string) (*protocol.Listing, error) {
	if path == "" {
		path = home
	}
	if path == "" {
		return nil, errors.New("无法确定目录")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	abs = filepath.Clean(abs)
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("不是目录")
	}
	dirEntries, err := os.ReadDir(abs)
	if err != nil {
		return nil, err
	}
	entries := make([]protocol.Entry, 0, len(dirEntries))
	truncated := false
	for _, de := range dirEntries {
		if len(entries) >= protocol.MaxListingItems {
			truncated = true
			break
		}
		name := de.Name()
		if de.IsDir() && name == ".p2p-tmp" {
			continue
		}
		full := filepath.Join(abs, name)
		st, err := os.Stat(full)
		if err != nil {
			continue
		}
		regular := st.Mode().IsRegular()
		if !st.IsDir() && !regular {
			continue
		}
		entries = append(entries, protocol.Entry{
			Name:    name,
			Path:    full,
			IsDir:   st.IsDir(),
			Size:    st.Size(),
			MTime:   st.ModTime().UnixNano(),
			Regular: regular,
		})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	listing := &protocol.Listing{
		Path:      abs,
		Parent:    parentDir(abs),
		Home:      home,
		Entries:   entries,
		Truncated: truncated,
	}
	return listing, nil
}

func parentDir(abs string) string {
	p := filepath.Dir(abs)
	if p == abs {
		return ""
	}
	return p
}

// fileID is stable for the same source role, absolute path, size and mtime.
// A source modification therefore gets a new identity and won't reuse an old
// partial file.
func fileID(role protocol.Role, absPath string, size int64, mtime int64) string {
	h := sha256.New()
	h.Write([]byte(role))
	h.Write([]byte{0})
	h.Write([]byte(absPath))
	h.Write([]byte{0})
	h.Write([]byte(fmt.Sprintf("%d", size)))
	h.Write([]byte{0})
	h.Write([]byte(fmt.Sprintf("%d", mtime)))
	return hex.EncodeToString(h.Sum(nil))
}

// fileForPath stats one source file and builds its local descriptor.
func fileForPath(role protocol.Role, path string) (*JobFile, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	abs = filepath.Clean(abs)
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s 是目录，只能选择文件", filepath.Base(abs))
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s 不是普通文件", filepath.Base(abs))
	}
	mtime := st.ModTime().UnixNano()
	id := fileID(role, abs, st.Size(), mtime)
	return &JobFile{
		FileMeta: protocol.FileMeta{
			FileID: id,
			Name:   filepath.Base(abs),
			Size:   st.Size(),
			MTime:  mtime,
		},
		LocalPath: abs,
	}, nil
}

// resolveSourcePaths validates selected files locally. Source file ids are
// computed with the source role.
func resolveSourcePaths(role protocol.Role, paths []string) ([]*JobFile, error) {
	if len(paths) == 0 {
		return nil, errors.New("没有选择文件")
	}
	if len(paths) > 2000 {
		return nil, errors.New("一次选择的文件过多")
	}
	out := make([]*JobFile, 0, len(paths))
	seen := map[string]bool{}
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return nil, errors.New("文件路径必须是绝对路径")
		}
		jf, err := fileForPath(role, p)
		if err != nil {
			return nil, err
		}
		if seen[jf.FileID] {
			continue
		}
		seen[jf.FileID] = true
		out = append(out, jf)
	}
	if len(out) == 0 {
		return nil, errors.New("没有可传输的文件")
	}
	return out, nil
}

// validateReceivedFiles checks a descriptor supplied by the peer. FileIDs are
// used as state file names, so they are restricted to lowercase hex.
func validateReceivedFiles(files []protocol.FileMeta) error {
	if len(files) == 0 {
		return errors.New("任务没有文件")
	}
	if len(files) > 2000 {
		return errors.New("任务文件过多")
	}
	seen := map[string]bool{}
	for _, f := range files {
		if len(f.FileID) != 64 || !isLowerHex(f.FileID) {
			return errors.New("非法文件标识")
		}
		if f.Size < 0 {
			return errors.New("非法文件大小")
		}
		if strings.TrimSpace(f.Name) == "" {
			return errors.New("非法文件名")
		}
		if seen[f.FileID] {
			return errors.New("重复文件标识")
		}
		seen[f.FileID] = true
	}
	return nil
}

func isLowerHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return s != ""
}

// ensureExpectedFiles rejects a retry offer whose source files changed since
// the operation's first successful attempt. A source modification gets a new
// fileId; silently accepting it would start a second copy instead of resuming.
func ensureExpectedFiles(expected, got []protocol.FileMeta) error {
	if len(expected) == 0 {
		return nil
	}
	if len(expected) != len(got) {
		return errors.New("源文件列表已变化，请重新选择后再传输")
	}
	for i := range expected {
		e, g := expected[i], got[i]
		if e.FileID != g.FileID || e.Name != g.Name || e.Size != g.Size || e.MTime != g.MTime {
			return errors.New("源文件已变化，请重新选择后再传输")
		}
	}
	return nil
}

func metasOf(files []*JobFile) []protocol.FileMeta {
	out := make([]protocol.FileMeta, 0, len(files))
	for _, f := range files {
		out = append(out, f.FileMeta)
	}
	return out
}

// sanitizeFilename returns a single safe path component. The Windows rules
// are applied deterministically even when running tests on another platform.
func sanitizeFilename(name string, windows bool) string {
	name = strings.ReplaceAll(name, "\\", "_")
	name = strings.ReplaceAll(name, "/", "_")
	var b strings.Builder
	for _, r := range name {
		if r == 0 || r < 0x20 || r == 0x7f {
			continue
		}
		if windows {
			switch r {
			case '<', '>', ':', '"', '|', '?', '*':
				b.WriteRune('_')
				continue
			}
		}
		if !utf8.ValidRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	name = b.String()
	if windows {
		name = strings.TrimRight(name, " .")
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		name = "file"
	}
	if windows {
		if isWindowsReserved(name) {
			name = "_" + name
		}
	}
	// Keep the name within conservative filesystem limits.
	if windows && len([]rune(name)) > 200 {
		name = string([]rune(name)[:200])
		name = strings.TrimRight(name, " .")
		if name == "" {
			name = "file"
		}
		if isWindowsReserved(name) {
			name = "_" + name
		}
	}
	if !windows && len(name) > 255 {
		name = name[:255]
	}
	return name
}

func isWindowsReserved(name string) bool {
	base := name
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.ToUpper(strings.TrimSpace(base))
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return base[3] >= '1' && base[3] <= '9'
	}
	return false
}

// uniqueDest returns a path in dir that does not currently exist. Names are
// "stem (n).ext" with dotfile handling.
func uniqueDest(dir, name string) (string, error) {
	candidate := filepath.Join(dir, name)
	for i := 0; i < 10000; i++ {
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
		if i == 9999 {
			break
		}
		ext := filepath.Ext(name)
		stem := strings.TrimSuffix(name, ext)
		if stem == "" {
			stem = name
			ext = ""
		}
		candidate = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i+1, ext))
	}
	return "", errors.New("无法生成不重名的目标文件名")
}

func isWindows() bool { return runtime.GOOS == "windows" }
