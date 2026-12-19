package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"p2p-transfer/internal/protocol"
)

// JobFile is a FileMeta plus the local source path (only meaningful on the
// source side).
type JobFile struct {
	protocol.FileMeta
	LocalPath string
}

// fileState is persisted by the receiving side for each file identity.
type fileState struct {
	FileID     string    `json:"file_id"`
	SourceName string    `json:"source_name"`
	Size       int64     `json:"size"`
	ChunkSize  int64     `json:"chunk_size"`
	Received   int64     `json:"received"`
	TempPath   string    `json:"temp_path"`
	FinalPath  string    `json:"final_path"`
	Completed  bool      `json:"completed"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type stateStore struct {
	dir string
	mu  sync.Mutex
}

func newStateStore(dir string) *stateStore { return &stateStore{dir: dir} }

func (s *stateStore) path(id string) string {
	return filepath.Join(s.dir, id+".json")
}

func (s *stateStore) load(id string) (*fileState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked(id)
}

func (s *stateStore) loadLocked(id string) (*fileState, error) {
	b, err := os.ReadFile(s.path(id))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st fileState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	if st.FileID != id {
		return nil, errors.New("state file id mismatch")
	}
	return &st, nil
}

func (s *stateStore) save(st *fileState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st.UpdatedAt = time.Now()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".state-*.tmp")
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
	target := s.path(st.FileID)
	if err := os.Rename(tmpName, target); err != nil {
		// Windows may refuse replacing an existing file in some situations.
		// Retrying after removal keeps state writes best-effort atomic; data
		// correctness still relies on the committed offset.
		_ = os.Remove(target)
		if err2 := os.Rename(tmpName, target); err2 != nil {
			return err2
		}
	}
	return nil
}

func (s *stateStore) remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.path(id))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *stateStore) dirPath() string { return s.dir }
