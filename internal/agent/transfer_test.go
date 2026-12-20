package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writePatternFile(t *testing.T, path string, size int, pattern byte) {
	t.Helper()
	buf := bytes.Repeat([]byte{pattern}, 1<<20)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for left := int64(size); left > 0; {
		n := int64(len(buf))
		if n > left {
			n = left
		}
		if _, err := f.Write(buf[:n]); err != nil {
			t.Fatal(err)
		}
		left -= n
	}
}

func readPatternCount(t *testing.T, path string, offset, size int64, pattern byte) int64 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	var found int64
	for pos := offset; pos < offset+size; {
		n := int64(len(buf))
		if n > offset+size-pos {
			n = offset + size - pos
		}
		m, err := f.ReadAt(buf[:n], pos)
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
		found += int64(bytes.Count(buf[:m], []byte{pattern}))
		pos += int64(m)
		if m == 0 {
			break
		}
	}
	return found
}

// TestResumeUsesCommittedOffset is the key resume proof: the receiver has a
// durable 10 MiB prefix with one sentinel pattern, while the source's first
// 10 MiB uses another pattern. After a successful transfer the final file's
// first 10 MiB must still be the receiver's committed prefix, proving the
// sender started at the persisted offset rather than re-sending from zero.
func TestResumeUsesCommittedOffset(t *testing.T) {
	root := t.TempDir()
	recvDir := filepath.Join(root, "recv")
	stateDir := filepath.Join(root, "state")
	cfg := &config.Client{ReceiveDir: recvDir, StateDir: stateDir}
	a := &Agent{cfg: cfg, state: newStateStore(stateDir), log: testLogger()}
	if err := a.ensureDirs(); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(root, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const total = int64(21 << 20)
	srcPath := filepath.Join(srcDir, "resume.bin")
	writePatternFile(t, srcPath, int(total), 'S')
	srcFile, err := fileForPath(protocol.RoleWindows, srcPath)
	if err != nil {
		t.Fatal(err)
	}

	// Receiver already has the first 10 MiB chunk durably committed, but
	// deliberately with different bytes ("P") than the source ("S").
	id := srcFile.FileID
	tempPath := filepath.Join(recvDir, ".p2p-tmp", id+".part")
	writePatternFile(t, tempPath, int(protocol.ChunkSize), 'P')
	finalPath := filepath.Join(recvDir, "resume.bin")
	st := &fileState{
		FileID:     id,
		SourceName: srcFile.Name,
		Size:       total,
		ChunkSize:  protocol.ChunkSize,
		Received:   protocol.ChunkSize,
		TempPath:   tempPath,
		FinalPath:  finalPath,
		Completed:  false,
	}
	if err := a.state.save(st); err != nil {
		t.Fatal(err)
	}

	srcJob := &job{
		a:         a,
		ID:        "resume-job",
		Direction: protocol.DirectionWinToUbuntu,
		Source:    true,
		inbox:     make(chan protocol.Envelope, 4),
		ctx:       context.Background(),
		files:     []*JobFile{srcFile},
	}
	recvJob := &job{
		a:         a,
		ID:        "resume-job",
		Direction: protocol.DirectionWinToUbuntu,
		Source:    false,
		inbox:     make(chan protocol.Envelope, 4),
		ctx:       context.Background(),
		files:     []*JobFile{{FileMeta: srcFile.FileMeta}},
	}
	srcJob.setFiles(srcJob.files)
	recvJob.setFiles(recvJob.files)

	var waitMu sync.Mutex
	var waits []time.Duration
	srcJob.chunkDelayMS = 100
	srcJob.testChunkDelay = func(d time.Duration) error {
		waitMu.Lock()
		waits = append(waits, d)
		waitMu.Unlock()
		return nil
	}

	c1, c2 := net.Pipe()
	var wg sync.WaitGroup
	wg.Add(1)
	var recvErr error
	go func() {
		defer wg.Done()
		recvErr = recvJob.runTransfer(c2)
	}()
	sendErr := srcJob.runTransfer(c1)
	if sendErr != nil {
		t.Fatalf("sender: %v", sendErr)
	}
	wg.Wait()
	_ = c1.Close()
	_ = c2.Close()
	if recvErr != nil {
		t.Fatalf("receiver: %v", recvErr)
	}

	waitMu.Lock()
	gotWaits := append([]time.Duration(nil), waits...)
	waitMu.Unlock()
	if len(gotWaits) != 2 {
		t.Fatalf("chunk waits = %d, want one per acknowledged remaining chunk (2)", len(gotWaits))
	}
	for i, d := range gotWaits {
		if d != 100*time.Millisecond {
			t.Fatalf("chunk wait %d = %s, want 100ms", i, d)
		}
	}

	// First 10 MiB must remain the receiver's committed prefix; the rest
	// must be the source's data. A from-zero transfer would have overwritten
	// the prefix with 'S'.
	if got := readPatternCount(t, finalPath, 0, protocol.ChunkSize, 'P'); got != protocol.ChunkSize {
		t.Fatalf("committed prefix was re-sent or truncated: found %d P bytes, want %d", got, protocol.ChunkSize)
	}
	if got := readPatternCount(t, finalPath, protocol.ChunkSize, total-protocol.ChunkSize, 'S'); got != total-protocol.ChunkSize {
		t.Fatalf("remaining bytes not transferred correctly: found %d S bytes", got)
	}
	info, err := os.Stat(finalPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != total {
		t.Fatalf("final size %d, want %d", info.Size(), total)
	}
	var finalState fileState
	b, err := os.ReadFile(filepath.Join(stateDir, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &finalState); err != nil {
		t.Fatal(err)
	}
	if !finalState.Completed || finalState.Received != total {
		t.Fatalf("final state not completed: %+v", finalState)
	}
}

func TestPrepareReceiveRejectsOversizedTempAndResumes(t *testing.T) {
	root := t.TempDir()
	recvDir := filepath.Join(root, "recv")
	stateDir := filepath.Join(root, "state")
	cfg := &config.Client{ReceiveDir: recvDir, StateDir: stateDir}
	a := &Agent{cfg: cfg, state: newStateStore(stateDir), log: testLogger()}
	if err := a.ensureDirs(); err != nil {
		t.Fatal(err)
	}
	const total = int64(25 << 20)
	id := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	meta := protocol.FileMeta{FileID: id, Name: "partial.bin", Size: total}
	temp := filepath.Join(recvDir, ".p2p-tmp", id+".part")
	writePatternFile(t, temp, int(20<<20), 'X') // uncommitted tail beyond state
	st := &fileState{
		FileID: id, SourceName: meta.Name, Size: total, ChunkSize: protocol.ChunkSize,
		Received: 10 << 20, TempPath: temp, FinalPath: filepath.Join(recvDir, "partial.bin"),
	}
	if err := a.state.save(st); err != nil {
		t.Fatal(err)
	}
	j := &job{a: a, ctx: context.Background(), files: []*JobFile{{FileMeta: meta}}}
	open, err := j.prepareReceive(meta, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer open.fh.Close()
	if open.offset != 10<<20 {
		t.Fatalf("offset=%d, want 10 MiB", open.offset)
	}
	info, err := os.Stat(temp)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 10<<20 {
		t.Fatalf("uncommitted temp tail not truncated: %d", info.Size())
	}
}

func TestPrepareReceiveSkipsCompletedFinal(t *testing.T) {
	root := t.TempDir()
	recvDir := filepath.Join(root, "recv")
	stateDir := filepath.Join(root, "state")
	cfg := &config.Client{ReceiveDir: recvDir, StateDir: stateDir}
	a := &Agent{cfg: cfg, state: newStateStore(stateDir), log: testLogger()}
	if err := a.ensureDirs(); err != nil {
		t.Fatal(err)
	}
	id := "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	final := filepath.Join(recvDir, "done.bin")
	writePatternFile(t, final, 1024, 'D')
	st := &fileState{
		FileID: id, SourceName: "done.bin", Size: 1024, ChunkSize: protocol.ChunkSize,
		Received: 1024, FinalPath: final, Completed: true,
	}
	if err := a.state.save(st); err != nil {
		t.Fatal(err)
	}
	meta := protocol.FileMeta{FileID: id, Name: "done.bin", Size: 1024}
	j := &job{a: a, ctx: context.Background(), files: []*JobFile{{FileMeta: meta}}}
	open, err := j.prepareReceive(meta, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !open.skip || open.finalPath != final {
		t.Fatalf("expected completed skip, got %+v", open)
	}
}

func TestWaitChunkDelayUsesConfiguredDuration(t *testing.T) {
	j := &job{chunkDelayMS: 50, ctx: context.Background()}
	start := time.Now()
	if err := j.waitChunkDelay(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 45*time.Millisecond {
		t.Fatalf("chunk delay returned after %s, want about 50ms", elapsed)
	}
}

func TestWaitChunkDelayHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j := &job{chunkDelayMS: 5000, ctx: ctx}
	done := make(chan error, 1)
	go func() { done <- j.waitChunkDelay() }()
	start := time.Now()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("wait error = %v, want context canceled", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("canceled chunk delay took %s", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("chunk delay did not return after cancellation")
	}
}
