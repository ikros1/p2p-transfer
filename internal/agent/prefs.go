package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"p2p-transfer/internal/protocol"
)

const prefsFileName = "prefs.json"

type uiPrefs struct {
	AllowRelay   *bool `json:"allow_relay,omitempty"`
	ChunkDelayMS *int  `json:"chunk_delay_ms,omitempty"`
}

func prefsPath(stateDir string) string {
	return filepath.Join(stateDir, prefsFileName)
}

// loadUIPrefs reads the persisted UI choices. A missing file is not an error;
// fields absent from an older file are left nil so the caller can apply its
// own defaults. A corrupt file or an out-of-range stored delay is reported.
func loadUIPrefs(stateDir string) (uiPrefs, error) {
	var p uiPrefs
	b, err := os.ReadFile(prefsPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return p, nil
		}
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if p.ChunkDelayMS != nil {
		if err := protocol.ValidateChunkDelayMS(*p.ChunkDelayMS); err != nil {
			return uiPrefs{}, fmt.Errorf("invalid chunk_delay_ms in prefs: %w", err)
		}
	}
	return p, nil
}

// saveUIPrefs replaces the preference file atomically. Callers serialize
// saves and build the full snapshot from the current Agent state so changing
// one setting cannot accidentally erase the other.
func saveUIPrefs(stateDir string, p uiPrefs) error {
	if stateDir == "" {
		return errors.New("state_dir is empty")
	}
	if p.ChunkDelayMS != nil {
		if err := protocol.ValidateChunkDelayMS(*p.ChunkDelayMS); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	target := prefsPath(stateDir)
	tmp, err := os.CreateTemp(stateDir, ".prefs-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		// Windows may refuse replacing an existing file.
		_ = os.Remove(target)
		if err2 := os.Rename(tmpName, target); err2 != nil {
			return err2
		}
	}
	return nil
}
