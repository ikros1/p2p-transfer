package agent

import (
	"context"
	"errors"
	"sync"
	"time"

	"p2p-transfer/internal/protocol"
)

const (
	// After this many real P2P failures (setup failures or link drops) inside
	// one user-initiated transfer, the next attempt uses the relay when the
	// user allowed it. The initial attempt therefore gets one automatic P2P
	// retry before relay is considered.
	maxP2PFailuresBeforeRelay = 2
	retryBackoffInitial       = time.Second
	retryBackoffMax           = 30 * time.Second
)

// transferOp is one user-requested transfer. It may contain several job
// attempts; each attempt uses a fresh job/session while the receiver keeps
// resuming from durable file state.
type transferOp struct {
	a         *Agent
	id        string
	direction string
	paths     []string
	ctx       context.Context
	cancel    context.CancelFunc
	wakeCh    chan struct{}

	mu           sync.Mutex
	attempt      int
	p2pFailures  int
	backoffStep  int
	nextAt       time.Time
	waiting      string
	lastError    string
	plannedRelay bool
	stopped      bool
	stopStatus   string
	stopReason   string
	skipBackoff  bool
	policyWake   bool
	finished     bool

	sourceFiles  []*JobFile
	initialFiles []protocol.FileMeta
}

func newTransferOp(a *Agent, id, direction string, paths []string, sourceFiles []*JobFile) *transferOp {
	ctx, cancel := context.WithCancel(a.ctx)
	return &transferOp{
		a:           a,
		id:          id,
		direction:   direction,
		paths:       append([]string(nil), paths...),
		ctx:         ctx,
		cancel:      cancel,
		wakeCh:      make(chan struct{}, 1),
		sourceFiles: sourceFiles,
	}
}

func (op *transferOp) wake() {
	select {
	case op.wakeCh <- struct{}{}:
	default:
	}
}

func (op *transferOp) stop(status, reason string) {
	op.mu.Lock()
	if !op.stopped {
		op.stopped = true
		op.stopStatus = status
		op.stopReason = reason
	}
	op.mu.Unlock()
	op.cancel()
	op.wake()
}

func (op *transferOp) isStopped() bool {
	op.mu.Lock()
	defer op.mu.Unlock()
	return op.stopped
}

func (op *transferOp) notifyPolicy() {
	op.mu.Lock()
	op.policyWake = true
	op.mu.Unlock()
	op.wake()
}

func (op *transferOp) allowImmediate() bool {
	op.mu.Lock()
	defer op.mu.Unlock()
	if op.skipBackoff || op.policyWake {
		op.skipBackoff = false
		op.policyWake = false
		return true
	}
	return false
}

func (op *transferOp) initialFilesSnapshot() []protocol.FileMeta {
	op.mu.Lock()
	defer op.mu.Unlock()
	return append([]protocol.FileMeta(nil), op.initialFiles...)
}

// initialFiles is used by the job handshake to decide whether this is the
// first successful offer of the operation.
func (op *transferOp) initialFilesLen() int {
	op.mu.Lock()
	defer op.mu.Unlock()
	return len(op.initialFiles)
}

func (op *transferOp) recordInitialFiles(files []protocol.FileMeta) {
	op.mu.Lock()
	defer op.mu.Unlock()
	if len(op.initialFiles) != 0 {
		return
	}
	op.initialFiles = append([]protocol.FileMeta(nil), files...)
}

func (op *transferOp) setWaiting(reason string) {
	op.mu.Lock()
	op.waiting = reason
	op.nextAt = time.Time{}
	op.mu.Unlock()
}

func (op *transferOp) snapshot() RetryStatus {
	op.mu.Lock()
	defer op.mu.Unlock()
	return RetryStatus{
		ID:            op.id,
		Active:        !op.finished,
		Attempt:       op.attempt,
		P2PFailures:   op.p2pFailures,
		UseRelay:      op.plannedRelay,
		NextAttemptAt: op.nextAt,
		Waiting:       op.waiting,
		LastError:     op.lastError,
	}
}

// runOperation is the automatic retry loop. It runs only for Windows-initiated
// transfers; the Ubuntu side follows each job attempt.
func (a *Agent) runOperation(op *transferOp) {
	defer op.cancel()
	defer a.finishOperation(op)
	for {
		if !a.waitOperationReady(op) {
			return
		}
		if op.isStopped() || a.ctx.Err() != nil {
			return
		}
		op.mu.Lock()
		attempt := op.attempt + 1
		op.attempt = attempt
		plannedRelay := a.relayAllowed() && op.p2pFailures >= maxP2PFailuresBeforeRelay
		op.plannedRelay = plannedRelay
		op.waiting = ""
		op.nextAt = time.Time{}
		op.skipBackoff = false
		op.policyWake = false
		op.mu.Unlock()

		id, err := randomHex(16)
		if err != nil {
			op.mu.Lock()
			op.lastError = "生成任务标识失败: " + err.Error()
			op.mu.Unlock()
			op.stop(statusFailed, "生成任务标识失败")
			return
		}
		j := newJob(a, id, op.direction, op.direction == protocol.DirectionWinToUbuntu, op.paths, a.chunkDelay())
		j.op = op
		j.attempt = attempt
		j.useRelay = plannedRelay
		j.sourceFiles = op.sourceFiles
		j.expectedFiles = op.initialFilesSnapshot()
		if err := a.attachOperationJob(op, j); err != nil {
			if op.isStopped() {
				return
			}
			op.setWaiting("peer_busy")
			if !a.waitWake(op, 500*time.Millisecond) {
				return
			}
			continue
		}
		var res jobResult
		if a.testRunJob != nil {
			res = a.testRunJob(j)
		} else {
			res = a.runJob(j)
		}
		op.recordResult(res)
		if res.snap.Status == statusCompleted {
			a.log.Info("transfer operation completed", "op", op.id, "attempts", attempt, "mode", res.snap.Mode)
			return
		}
		if op.isStopped() {
			return
		}
		if res.class == "" {
			op.mu.Lock()
			op.waiting = ""
			op.nextAt = time.Time{}
			op.mu.Unlock()
			a.log.Info("transfer operation stopped on permanent error", "op", op.id, "error", res.snap.Error)
			return
		}
		if res.class == protocol.RetryClassP2P && !plannedRelay {
			op.mu.Lock()
			op.p2pFailures++
			op.mu.Unlock()
		}
		delay := a.scheduleRetry(op, res.class, res.snap.Error)
		a.log.Warn("transfer attempt failed; retrying", "op", op.id, "attempt", attempt, "class", res.class, "mode", res.snap.Mode, "delay", delay.String(), "error", res.snap.Error)
		if !a.waitBackoff(op, delay) {
			return
		}
	}
}

func (a *Agent) attachOperationJob(op *transferOp, j *job) error {
	if op.isStopped() {
		return errors.New("operation stopped")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.op != op {
		return errors.New("operation no longer active")
	}
	if a.active != nil {
		return errors.New("another job is active")
	}
	a.active = j
	return nil
}

func (op *transferOp) recordResult(res jobResult) {
	op.mu.Lock()
	defer op.mu.Unlock()
	op.lastError = res.snap.Error
	op.waiting = ""
	op.nextAt = time.Time{}
}

func (a *Agent) scheduleRetry(op *transferOp, class, errText string) time.Duration {
	op.mu.Lock()
	defer op.mu.Unlock()
	var delay time.Duration
	if class == protocol.RetryClassPeerBusy {
		delay = time.Second
	} else {
		op.backoffStep++
		shift := op.backoffStep - 1
		if shift < 0 {
			shift = 0
		}
		if shift > 5 {
			shift = 5
		}
		delay = retryBackoffInitial << uint(shift)
		if delay > retryBackoffMax {
			delay = retryBackoffMax
		}
	}
	op.nextAt = time.Now().Add(delay)
	op.waiting = "backoff"
	op.lastError = errText
	return delay
}

func (a *Agent) waitOperationReady(op *transferOp) bool {
	for {
		if op.isStopped() || a.ctx.Err() != nil {
			return false
		}
		a.mu.Lock()
		sameOp := a.op == op
		ctrl := a.ctrl
		peerOnline := a.peerOnline
		active := a.active
		a.mu.Unlock()
		if !sameOp {
			return false
		}
		if ctrl != nil && peerOnline && active == nil {
			op.setWaiting("")
			return true
		}
		if ctrl == nil {
			op.setWaiting("server")
		} else if active != nil {
			op.setWaiting("attempt")
		} else {
			op.setWaiting("peer")
		}
		if !a.waitWake(op, 500*time.Millisecond) {
			return false
		}
	}
}

func (a *Agent) waitBackoff(op *transferOp, delay time.Duration) bool {
	deadline := time.Now().Add(delay)
	for {
		if op.isStopped() || a.ctx.Err() != nil {
			return false
		}
		if op.allowImmediate() {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return true
		}
		t := time.NewTimer(remaining)
		select {
		case <-op.ctx.Done():
			t.Stop()
			return false
		case <-op.wakeCh:
			t.Stop()
		case <-t.C:
			return true
		}
	}
}

// waitWake waits for a wake or timeout. It returns false when the operation
// was stopped or the agent is shutting down.
func (a *Agent) waitWake(op *transferOp, timeout time.Duration) bool {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-op.ctx.Done():
		return false
	case <-op.wakeCh:
		return !op.isStopped()
	case <-t.C:
		return !op.isStopped()
	}
}

func (a *Agent) finishOperation(op *transferOp) {
	op.mu.Lock()
	op.finished = true
	op.waiting = ""
	op.nextAt = time.Time{}
	stopped, status, reason := op.stopped, op.stopStatus, op.stopReason
	op.mu.Unlock()
	a.mu.Lock()
	if a.op == op {
		a.op = nil
	}
	if stopped && status != "" {
		// A stop while no attempt was active must still leave a terminal
		// visible snapshot for the UI.
		if a.last == nil || (a.last.Status != statusCompleted && (a.last.Status != status || a.last.Error != reason)) {
			var snap JobSnapshot
			if a.last != nil {
				snap = *a.last
				snap.Files = append([]FileProgress(nil), a.last.Files...)
			}
			snap.ID = op.id
			snap.Direction = op.direction
			snap.Status = status
			snap.Error = reason
			snap.UpdatedAt = time.Now()
			a.last = &snap
		}
	}
	a.mu.Unlock()
	a.log.Info("transfer operation finished", "op", op.id, "stopped", stopped, "status", status, "reason", reason)
}

func (a *Agent) findOperation() *transferOp {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.op
}

// RetryNow skips the current backoff when an operation is waiting to retry.
func (a *Agent) RetryNow() bool {
	op := a.findOperation()
	if op == nil {
		return false
	}
	op.mu.Lock()
	op.skipBackoff = true
	op.mu.Unlock()
	op.wake()
	return true
}

func (a *Agent) stopOperation(status, reason string) {
	op := a.findOperation()
	if op == nil {
		return
	}
	op.stop(status, reason)
	a.mu.Lock()
	j := a.active
	a.mu.Unlock()
	if j != nil {
		j.abortWith(status, reason, "")
	}
}
