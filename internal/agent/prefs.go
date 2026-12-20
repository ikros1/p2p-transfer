package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const prefsFileName = "prefs.json"

type uiPrefs struct {
	AllowRelay *bool `json:"allow_relay,omitempty"`
}

func prefsPath(stateDir string) string {
	return filepath.Join(stateDir, prefsFileName)
}

// loadAllowRelayPref returns (value, present, error). A missing file is not an
// error; a corrupt file is reported so the caller can keep the config default.
func loadAllowRelayPref(stateDir string) (bool, bool, error) {
	b, err := os.ReadFile(prefsPath(stateDir))
	if err != nil {
		if os.IsNotExist(err) {
			return false, false, nil
		}
		return false, false, err
	}
	var p uiPrefs
	if err := json.Unmarshal(b, &p); err != nil {
		return false, false, err
	}
	if p.AllowRelay == nil {
		return false, false, nil
	}
	return *p.AllowRelay, true, nil
}

func saveAllowRelayPref(stateDir string, value bool) error {
	if stateDir == "" {
		return errors.New("state_dir is empty")
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	v := value
	b, err := json.MarshalIndent(uiPrefs{AllowRelay: &v}, "", "  ")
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
