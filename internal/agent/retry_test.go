package agent

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
)

func newRetryTestAgent(t *testing.T, allowRelay bool, runner func(*job) jobResult) (*Agent, string) {
	t.Helper()
	cfg := &config.Client{StateDir: t.TempDir(), ReceiveDir: t.TempDir()}
	if allowRelay {
		v := true
		cfg.AllowRelay = &v
	}
	a, err := New(cfg, protocol.RoleWindows, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	a.ctrl = &controlClient{}
	a.peerOnline = true
	a.testRunJob = runner
	src := filepath.Join(t.TempDir(), "retry.bin")
	if err := os.WriteFile(src, make([]byte, 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a.mu.Lock()
		a.ctrl = nil
		a.mu.Unlock()
		a.Close()
	})
	return a, src
}

func waitStatus(t *testing.T, a *Agent, timeout time.Duration, ok func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := a.Status()
		if ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("condition not reached: retry=%+v job=%+v", st.Retry, st.Job)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestAutoRetryEscalatesToRelayAfterTwoP2PFailures(t *testing.T) {
	var mu sync.Mutex
	var attempts []int
	var relay []bool
	var fileIDs []string
	runner := func(j *job) jobResult {
		mu.Lock()
		attempts = append(attempts, j.attempt)
		relay = append(relay, j.useRelay)
		for _, f := range j.sourceFiles {
			fileIDs = append(fileIDs, f.FileID)
		}
		mu.Unlock()
		if j.useRelay {
			snap := j.a.finishJob(j, statusCompleted, "")
			return jobResult{snap: snap}
		}
		snap := j.a.finishJob(j, statusFailed, "模拟 P2P 断线")
		return jobResult{snap: snap, class: protocol.RetryClassP2P}
	}
	a, src := newRetryTestAgent(t, true, runner)
	if err := a.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		t.Fatal(err)
	}
	st := waitStatus(t, a, 15*time.Second, func(st Status) bool {
		return st.Job != nil && st.Job.Status == statusCompleted && st.Retry == nil
	})
	if st.Job.Status != statusCompleted {
		t.Fatalf("job did not complete: %+v", *st.Job)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) != 3 {
		t.Fatalf("attempts=%v, want 3", attempts)
	}
	if relay[0] || relay[1] || !relay[2] {
		t.Fatalf("relay flags=%v, want [false false true]", relay)
	}
	if len(fileIDs) != 3 || fileIDs[0] != fileIDs[1] || fileIDs[1] != fileIDs[2] {
		t.Fatalf("source file identity changed across attempts: %v", fileIDs)
	}
}

func TestChunkDelaySnapshotChangesOnNextAttempt(t *testing.T) {
	var mu sync.Mutex
	var delays []int
	runner := func(j *job) jobResult {
		mu.Lock()
		delays = append(delays, j.chunkDelayMS)
		count := len(delays)
		mu.Unlock()
		if count == 1 {
			snap := j.a.finishJob(j, statusFailed, "模拟网络失败")
			return jobResult{snap: snap, class: protocol.RetryClassP2P}
		}
		snap := j.a.finishJob(j, statusCompleted, "")
		return jobResult{snap: snap}
	}
	a, src := newRetryTestAgent(t, false, runner)
	if err := a.SetChunkDelayMS(80); err != nil {
		t.Fatal(err)
	}
	if err := a.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, a, 5*time.Second, func(st Status) bool {
		return st.Retry != nil && st.Job != nil && st.Job.Status == statusFailed && st.Retry.Attempt == 1
	})
	if err := a.SetChunkDelayMS(250); err != nil {
		t.Fatal(err)
	}
	if !a.RetryNow() {
		t.Fatal("retry was not waiting for an immediate retry")
	}
	waitStatus(t, a, 5*time.Second, func(st Status) bool {
		return st.Job != nil && st.Job.Status == statusCompleted && st.Retry == nil
	})
	mu.Lock()
	defer mu.Unlock()
	if len(delays) != 2 || delays[0] != 80 || delays[1] != 250 {
		t.Fatalf("attempt chunk delays = %v, want [80 250]", delays)
	}
}

func TestAutoRetryNeverUsesRelayWhenDisabled(t *testing.T) {
	var mu sync.Mutex
	var attempts []int
	var relay []bool
	runner := func(j *job) jobResult {
		mu.Lock()
		attempts = append(attempts, j.attempt)
		relay = append(relay, j.useRelay)
		mu.Unlock()
		snap := j.a.finishJob(j, statusFailed, "模拟 P2P 断线")
		return jobResult{snap: snap, class: protocol.RetryClassP2P}
	}
	a, src := newRetryTestAgent(t, false, runner)
	if err := a.StartTransfer(protocol.DirectionWinToUbuntu, []string{src}); err != nil {
		t.Fatal(err)
	}
	// Skip backoff so the test does not spend seconds waiting.
	deadline := time.Now().Add(15 * time.Second)
	for {
		st := a.Status()
		if st.Retry != nil && st.Retry.P2PFailures >= 2 && st.Retry.Attempt >= 2 {
			if st.Retry.UseRelay {
				t.Fatalf("relay planned while disabled: %+v", st.Retry)
			}
			a.RetryNow()
			if st.Retry.Attempt >= 3 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("retries did not progress: retry=%+v", st.Retry)
		}
		time.Sleep(25 * time.Millisecond)
	}
	mu.Lock()
	for i, v := range relay {
		if v {
			mu.Unlock()
			t.Fatalf("attempt %d used relay while disabled", i+1)
		}
	}
	mu.Unlock()
	if err := a.CancelActiveTransfer(); err != nil {
		t.Fatal(err)
	}
	st := waitStatus(t, a, 10*time.Second, func(st Status) bool {
		return st.Retry == nil && st.Job != nil && st.Job.Status == statusCancelled
	})
	if st.Job.Status != statusCancelled {
		t.Fatalf("operation was not cancelled: %+v", *st.Job)
	}
}
