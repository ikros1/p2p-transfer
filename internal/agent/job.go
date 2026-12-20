package agent

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"p2p-transfer/internal/protocol"
	"p2p-transfer/internal/secure"
)

const (
	statusPreparing  = "preparing"
	statusConnecting = "connecting"
	statusTransfer   = "transferring"
	statusCompleted  = "completed"
	statusFailed     = "failed"
	statusCancelled  = "cancelled"

	modeP2P   = "p2p"
	modeRelay = "relay"

	relayWarning = "P2P 重试失败，已切换到公网流量转发"

	handshakeTimeout     = 30 * time.Second
	p2pRegistrationWait  = time.Second
	ubuntuSetupGraceTime = 5 * time.Second
)

type job struct {
	a            *Agent
	ID           string
	Direction    string
	Source       bool
	paths        []string
	op           *transferOp
	attempt      int
	useRelay     bool
	chunkDelayMS int
	// sourceFiles are resolved once by the operation for Windows-sourced
	// transfers so retries keep the same file identity.
	sourceFiles []*JobFile
	// expectedFiles, when set on Windows as the receiver, must match the
	// job_offer of a retry attempt exactly.
	expectedFiles []protocol.FileMeta

	inbox  chan protocol.Envelope
	ctx    context.Context
	cancel context.CancelFunc

	mu           sync.Mutex
	files        []*JobFile
	snap         JobSnapshot
	key          *protocol.KeyMaterial
	peerPub      string
	keys         *protocol.SessionKeys
	transport    io.ReadWriteCloser
	closer       io.Closer
	done         bool
	cancelStatus string
	cancelReason string
	cancelClass  string
	cancelOnce   sync.Once

	handshakeDeadline time.Time
	// testChunkDelay replaces the real per-chunk timer in tests.
	testChunkDelay func(time.Duration) error
}

func newJob(a *Agent, id, direction string, source bool, paths []string, chunkDelayMS int) *job {
	ctx, cancel := context.WithCancel(a.ctx)
	return &job{
		a:            a,
		ID:           id,
		Direction:    direction,
		Source:       source,
		paths:        append([]string(nil), paths...),
		chunkDelayMS: chunkDelayMS,
		inbox:        make(chan protocol.Envelope, 128),
		ctx:          ctx,
		cancel:       cancel,
		snap: JobSnapshot{
			ID:        id,
			Direction: direction,
			Status:    statusPreparing,
			UpdatedAt: time.Now(),
		},
	}
}

func (j *job) snapshot() JobSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := j.snap
	cp.Files = append([]FileProgress(nil), j.snap.Files...)
	return cp
}

func (j *job) setStatus(status, errText string) {
	j.mu.Lock()
	j.snap.Status = status
	j.snap.Error = errText
	j.snap.UpdatedAt = time.Now()
	j.mu.Unlock()
}

func (j *job) setMode(mode, warning string) {
	j.mu.Lock()
	j.snap.Mode = mode
	j.snap.Warning = warning
	j.snap.UpdatedAt = time.Now()
	j.mu.Unlock()
}

func (j *job) setFiles(files []*JobFile) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.files = files
	rows := make([]FileProgress, len(files))
	var total int64
	for i, f := range files {
		rows[i] = FileProgress{Name: f.Name, Size: f.Size, Status: "pending"}
		total += f.Size
	}
	j.snap.Files = rows
	j.snap.BytesTotal = total
	j.snap.UpdatedAt = time.Now()
}

func (j *job) beginFile(index int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if index < 0 || index >= len(j.snap.Files) {
		return
	}
	for i := range j.snap.Files {
		if i < index && j.snap.Files[i].Status != "done" {
			j.snap.Files[i].Status = "done"
		}
	}
	f := &j.snap.Files[index]
	f.Status = "transferring"
	j.snap.CurrentIndex = index
	j.snap.CurrentName = f.Name
	j.snap.CurrentTotal = f.Size
	j.snap.CurrentDone = f.Done
	j.snap.UpdatedAt = time.Now()
}

func (j *job) fileProgress(index int, done int64) {
	j.fileProgressWithRun(index, done, true)
}

// fileResumeProgress restores already-received bytes at the start of a file.
// The bytes belong in the total progress, but not in this run's speed.
func (j *job) fileResumeProgress(index int, done int64) {
	j.fileProgressWithRun(index, done, false)
}

func (j *job) fileProgressWithRun(index int, done int64, countAsRun bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if index < 0 || index >= len(j.snap.Files) {
		return
	}
	f := &j.snap.Files[index]
	if done < f.Done {
		done = f.Done
	}
	if done > f.Size {
		done = f.Size
	}
	delta := done - f.Done
	f.Done = done
	j.snap.BytesDone += delta
	if countAsRun {
		j.snap.RunBytesDone += delta
	}
	j.snap.CurrentDone = done
	j.snap.UpdatedAt = time.Now()
}

func (j *job) fileDone(index int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if index < 0 || index >= len(j.snap.Files) {
		return
	}
	f := &j.snap.Files[index]
	if f.Size > f.Done {
		j.snap.BytesDone += f.Size - f.Done
		f.Done = f.Size
	}
	f.Status = "done"
	j.snap.CurrentDone = f.Done
	j.snap.UpdatedAt = time.Now()
}

func (j *job) terminal(status, errText string) JobSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.done = true
	j.snap.Status = status
	j.snap.Error = errText
	j.snap.UpdatedAt = time.Now()
	cp := j.snap
	cp.Files = append([]FileProgress(nil), j.snap.Files...)
	return cp
}

// abort cancels the context and closes the current transport so that a runner
// blocked in network I/O wakes up promptly.
func (j *job) abort(status, reason string) {
	j.abortWith(status, reason, "")
}

func (j *job) abortWith(status, reason, class string) {
	j.cancelOnce.Do(func() {
		j.mu.Lock()
		if !j.done && j.cancelStatus == "" {
			j.cancelStatus = status
			j.cancelReason = reason
			j.cancelClass = class
		}
		tr := j.closer
		j.mu.Unlock()
		j.cancel()
		if tr != nil {
			if fc, ok := tr.(interface{ ForceClose() error }); ok {
				_ = fc.ForceClose()
			} else {
				_ = tr.Close()
			}
		}
	})
}

func (j *job) setCloser(c io.Closer) {
	j.mu.Lock()
	j.closer = c
	j.mu.Unlock()
	if j.ctx.Err() != nil && c != nil {
		_ = c.Close()
	}
}

func (j *job) setTransport(rw io.ReadWriteCloser) {
	j.mu.Lock()
	j.transport = rw
	j.closer = rw
	j.mu.Unlock()
	if j.ctx.Err() != nil {
		_ = rw.Close()
	}
}

func (j *job) closeTransport() {
	j.mu.Lock()
	tr := j.closer
	j.closer = nil
	j.transport = nil
	j.mu.Unlock()
	if tr != nil {
		_ = tr.Close()
	}
}

func (j *job) closeTransportGraceful(timeout time.Duration) {
	j.mu.Lock()
	tr := j.closer
	j.mu.Unlock()
	if tr == nil {
		return
	}
	if gc, ok := tr.(interface{ CloseGraceful(time.Duration) error }); ok {
		_ = gc.CloseGraceful(timeout)
	} else {
		_ = tr.Close()
	}
	j.closeTransport()
}

func (j *job) deriveKeys() error {
	if j.key == nil || j.peerPub == "" {
		return errors.New("缺少会话密钥材料")
	}
	keys, err := protocol.DeriveSessionKeys(j.key.Private, j.peerPub, []byte(j.ID), j.a.role)
	if err != nil {
		return fmt.Errorf("derive session keys: %w", err)
	}
	j.keys = keys
	return nil
}

func validPubKey(s string) bool {
	if s == "" {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func (j *job) next() (protocol.Envelope, error) {
	if !j.handshakeDeadline.IsZero() {
		left := time.Until(j.handshakeDeadline)
		if left <= 0 {
			return protocol.Envelope{}, failClass(protocol.RetryClassNetwork, errors.New("任务协商超时"))
		}
		t := time.NewTimer(left)
		defer t.Stop()
		select {
		case env := <-j.inbox:
			return env, nil
		case <-j.ctx.Done():
			return protocol.Envelope{}, j.ctx.Err()
		case <-t.C:
			return protocol.Envelope{}, failClass(protocol.RetryClassNetwork, errors.New("任务协商超时"))
		}
	}
	select {
	case env := <-j.inbox:
		return env, nil
	case <-j.ctx.Done():
		return protocol.Envelope{}, j.ctx.Err()
	}
}

func jobEndFromEnvelope(env protocol.Envelope) (protocol.JobEndData, error) {
	var d protocol.JobEndData
	if len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, &d); err != nil {
			return d, errors.New("无效的任务结束消息")
		}
	}
	if d.Status == "" {
		d.Status = statusFailed
	}
	errText := d.Error
	if errText == "" {
		errText = "对端任务失败"
	}
	return d, failClass(d.RetryClass, errors.New(errText))
}

type jobResult struct {
	snap  JobSnapshot
	class string
}

// runJob owns terminal synchronization and active-job cleanup. It returns the
// terminal snapshot and retry class so the Windows operation loop can decide
// whether to try again and whether the attempt used P2P.
func (a *Agent) runJob(j *job) jobResult {
	err := j.run()
	status := statusCompleted
	if err != nil {
		status = statusFailed
	}
	j.mu.Lock()
	cancelStatus, cancelReason, cancelClass := j.cancelStatus, j.cancelReason, j.cancelClass
	j.mu.Unlock()
	if cancelStatus != "" {
		status = cancelStatus
		if cancelReason != "" {
			err = errors.New(cancelReason)
		}
	}
	errText := ""
	if status != statusCompleted && err != nil {
		errText = err.Error()
	}
	class := ""
	if status != statusCompleted {
		class = cancelClass
		if class == "" && cancelStatus == "" {
			class = retryClassForError(err, j.snapshot().Mode)
		}
	}
	j.closeTransport()
	var snap JobSnapshot
	if a.role == protocol.RoleWindows {
		_ = j.sendJobEnd(status, errText, class)
		j.waitPeerEnd()
		snap = a.finishJob(j, status, errText)
	} else {
		// Clear first so an immediate new job request isn't rejected while
		// the final notification is on the wire.
		snap = a.finishJob(j, status, errText)
		_ = j.sendJobEnd(status, errText, class)
	}
	a.log.Info("job finished", "role", a.role, "job", j.ID, "status", status, "attempt", j.attempt, "class", class, "error", errText)
	return jobResult{snap: snap, class: class}
}

func (j *job) waitPeerEnd() {
	if j.ctx.Err() != nil {
		return
	}
	t := time.NewTimer(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case env := <-j.inbox:
			if env.Type == protocol.TypeJobEnd {
				return
			}
		case <-t.C:
			return
		case <-j.ctx.Done():
			return
		}
	}
}

func (j *job) sendJobEnd(status, errText, class string) error {
	return j.a.sendToPeer(protocol.TypeJobEnd, "", j.ID, protocol.JobEndData{Status: status, Error: errText, RetryClass: class})
}

func (j *job) run() error {
	j.handshakeDeadline = time.Now().Add(handshakeTimeout)
	if err := j.handshake(); err != nil {
		return err
	}
	j.handshakeDeadline = time.Time{}
	if err := j.ctx.Err(); err != nil {
		return err
	}
	if err := j.deriveKeys(); err != nil {
		return err
	}
	j.setStatus(statusConnecting, "")
	tr, err := j.setupTransport()
	if err != nil {
		return err
	}
	if err := j.ctx.Err(); err != nil {
		_ = tr.Close()
		return err
	}
	j.setTransport(tr)
	j.setStatus(statusTransfer, "")
	err = j.runTransfer(tr)
	if err == nil {
		// Make sure the final file_done acknowledgement is actually
		// acknowledged by the peer's KCP before this side tears down.
		j.closeTransportGraceful(4 * time.Second)
	} else {
		j.closeTransport()
	}
	return err
}

// ---- job handshake ----

func (j *job) handshake() error {
	if j.a.role == protocol.RoleWindows {
		return j.handshakeWindows()
	}
	return j.handshakeUbuntu()
}

func (j *job) handshakeWindows() error {
	km, err := protocol.NewKeyMaterial()
	if err != nil {
		return err
	}
	j.key = km
	delayMS := j.chunkDelayMS
	switch j.Direction {
	case protocol.DirectionWinToUbuntu:
		files := j.sourceFiles
		if len(files) == 0 {
			var err error
			files, err = resolveSourcePaths(protocol.RoleWindows, j.paths)
			if err != nil {
				return permanent(err)
			}
		}
		j.Source = true
		j.setFiles(files)
		req := protocol.JobRequestData{
			Direction:    j.Direction,
			Files:        metasOf(files),
			PubKey:       km.Public,
			ChunkDelayMS: &delayMS,
			UseRelay:     j.useRelay,
		}
		if err := j.a.sendToPeer(protocol.TypeJobRequest, "", j.ID, req); err != nil {
			return err
		}
		for {
			env, err := j.next()
			if err != nil {
				return err
			}
			switch env.Type {
			case protocol.TypeJobAccept:
				var d protocol.JobAcceptData
				_ = json.Unmarshal(env.Data, &d)
				if d.Error != "" {
					return errors.New(d.Error)
				}
				if !validPubKey(d.PubKey) {
					return errors.New("对端公钥无效")
				}
				j.peerPub = d.PubKey
				return nil
			case protocol.TypeJobReject:
				return rejectError(env)
			case protocol.TypeJobEnd:
				_, e := jobEndFromEnvelope(env)
				return e
			case protocol.TypeJobCancel:
				return errors.New("对端已取消任务")
			}
		}
	case protocol.DirectionUbuntuToWin:
		j.Source = false
		req := protocol.JobRequestData{
			Direction:    j.Direction,
			Paths:        append([]string(nil), j.paths...),
			PubKey:       km.Public,
			ChunkDelayMS: &delayMS,
			UseRelay:     j.useRelay,
		}
		if err := j.a.sendToPeer(protocol.TypeJobRequest, "", j.ID, req); err != nil {
			return err
		}
		for {
			env, err := j.next()
			if err != nil {
				return err
			}
			switch env.Type {
			case protocol.TypeJobOffer:
				var d protocol.JobOfferData
				if err := json.Unmarshal(env.Data, &d); err != nil {
					return errors.New("无效的任务描述")
				}
				if d.Direction != protocol.DirectionUbuntuToWin {
					_ = j.a.sendToPeer(protocol.TypeJobReject, "", j.ID, protocol.JobRejectData{Error: "方向不匹配"})
					return errors.New("对端任务方向不匹配")
				}
				if !validPubKey(d.PubKey) {
					_ = j.a.sendToPeer(protocol.TypeJobReject, "", j.ID, protocol.JobRejectData{Error: "无效公钥"})
					return errors.New("对端公钥无效")
				}
				if err := validateReceivedFiles(d.Files); err != nil {
					_ = j.a.sendToPeer(protocol.TypeJobReject, "", j.ID, protocol.JobRejectData{Error: err.Error()})
					return permanent(err)
				}
				if err := ensureExpectedFiles(j.expectedFiles, d.Files); err != nil {
					_ = j.a.sendToPeer(protocol.TypeJobReject, "", j.ID, protocol.JobRejectData{Error: err.Error()})
					return permanent(err)
				}
				if err := j.a.ensureDirs(); err != nil {
					_ = j.a.sendToPeer(protocol.TypeJobReject, "", j.ID, protocol.JobRejectData{Error: "接收目录不可写"})
					return permanent(err)
				}
				files := make([]*JobFile, 0, len(d.Files))
				for _, m := range d.Files {
					files = append(files, &JobFile{FileMeta: m})
				}
				j.setFiles(files)
				j.peerPub = d.PubKey
				if j.op != nil && j.op.initialFilesLen() == 0 {
					j.op.recordInitialFiles(d.Files)
				}
				if err := j.a.sendToPeer(protocol.TypeJobAccept, "", j.ID, protocol.JobAcceptData{}); err != nil {
					return err
				}
				return nil
			case protocol.TypeJobReject:
				return rejectError(env)
			case protocol.TypeJobEnd:
				_, e := jobEndFromEnvelope(env)
				return e
			case protocol.TypeJobCancel:
				return errors.New("对端已取消任务")
			}
		}
	default:
		return errors.New("无效的传输方向")
	}
}

func rejectError(env protocol.Envelope) error {
	var d protocol.JobRejectData
	_ = json.Unmarshal(env.Data, &d)
	if d.Error == "" {
		d.Error = "对端拒绝了任务"
	}
	return failClass(d.RetryClass, errors.New(d.Error))
}

func (j *job) handshakeUbuntu() error {
	env, err := j.next()
	if err != nil {
		return err
	}
	if env.Type == protocol.TypeJobCancel {
		return errors.New("对端已取消任务")
	}
	if env.Type != protocol.TypeJobRequest {
		return errors.New("无效的任务起始消息")
	}
	var req protocol.JobRequestData
	if err := json.Unmarshal(env.Data, &req); err != nil {
		return errors.New("无效任务请求")
	}
	if req.Direction != j.Direction {
		return errors.New("任务方向不匹配")
	}
	if !validPubKey(req.PubKey) {
		_ = j.a.sendToPeer(protocol.TypeJobReject, "", j.ID, protocol.JobRejectData{Error: "无效公钥"})
		return errors.New("公钥无效")
	}
	km, err := protocol.NewKeyMaterial()
	if err != nil {
		return err
	}
	j.key = km
	j.peerPub = req.PubKey
	reject := func(err error) error {
		_ = j.a.sendToPeer(protocol.TypeJobReject, "", j.ID, protocol.JobRejectData{Error: err.Error()})
		return permanent(err)
	}
	switch req.Direction {
	case protocol.DirectionWinToUbuntu:
		if err := validateReceivedFiles(req.Files); err != nil {
			return reject(err)
		}
		if err := j.a.ensureDirs(); err != nil {
			return reject(err)
		}
		j.Source = false
		files := make([]*JobFile, 0, len(req.Files))
		for _, m := range req.Files {
			files = append(files, &JobFile{FileMeta: m})
		}
		j.setFiles(files)
		return j.a.sendToPeer(protocol.TypeJobAccept, "", j.ID, protocol.JobAcceptData{PubKey: km.Public})
	case protocol.DirectionUbuntuToWin:
		files, err := resolveSourcePaths(protocol.RoleUbuntu, req.Paths)
		if err != nil {
			return reject(err)
		}
		j.Source = true
		j.setFiles(files)
		offer := protocol.JobOfferData{
			Direction: protocol.DirectionUbuntuToWin,
			Files:     metasOf(files),
			PubKey:    km.Public,
		}
		if err := j.a.sendToPeer(protocol.TypeJobOffer, "", j.ID, offer); err != nil {
			return err
		}
		for {
			env, err := j.next()
			if err != nil {
				return err
			}
			switch env.Type {
			case protocol.TypeJobAccept:
				var d protocol.JobAcceptData
				_ = json.Unmarshal(env.Data, &d)
				if d.Error != "" {
					return errors.New(d.Error)
				}
				return nil
			case protocol.TypeJobReject:
				return rejectError(env)
			case protocol.TypeJobEnd:
				_, e := jobEndFromEnvelope(env)
				return e
			case protocol.TypeJobCancel:
				return errors.New("对端已取消任务")
			}
		}
	default:
		return errors.New("无效的传输方向")
	}
}

// ---- transport setup ----

type punchResult struct {
	conn io.ReadWriteCloser
	err  error
}

func (j *job) sendP2PPrepare() error {
	ctrl := j.a.currentCtrl()
	if ctrl == nil {
		return failClass(protocol.RetryClassNetwork, errors.New("未连接到服务器"))
	}
	var candidates []string
	if j.a.udp != nil {
		// Make sure the server records the UDP source port that is valid right
		// now. A retry after NAT rebinding must receive the new reflexive
		// address, not the one from the last periodic registration.
		ctx, cancel := context.WithTimeout(j.ctx, p2pRegistrationWait)
		if err := j.a.udp.RefreshRegistration(ctx); err != nil {
			j.a.log.Warn("refresh UDP registration failed; using last known mapping", "job", j.ID, "err", err)
		}
		cancel()
		candidates = j.a.udp.LocalCandidates()
	}
	return ctrl.sendPayload(protocol.TypeP2PPrepare, "", j.ID, "", protocol.P2PPrepareData{Candidates: candidates})
}

func (j *job) startPunch(sessionHex string, candidates []string) (chan punchResult, context.CancelFunc, error) {
	sid, err := hex.DecodeString(sessionHex)
	if err != nil || len(sid) != 16 {
		return nil, nil, errors.New("服务器返回了无效的打洞会话")
	}
	if j.a.udp == nil {
		return nil, nil, errors.New("UDP 不可用")
	}
	ctx, cancel := context.WithCancel(j.ctx)
	ch := make(chan punchResult, 1)
	go func() {
		conn, err := j.a.udp.StartPunch(ctx, sid, j.keys.Punch, candidates)
		if err != nil {
			ch <- punchResult{err: err}
			return
		}
		// StartPunch returns a net.Conn; it is safe to use as an
		// io.ReadWriteCloser for the encrypted stream.
		ch <- punchResult{conn: conn}
	}()
	return ch, cancel, nil
}

func stopPunch(ch chan punchResult, cancel context.CancelFunc) {
	if cancel != nil {
		cancel()
	}
	if ch != nil {
		go func() {
			r := <-ch
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
	}
}

func (j *job) setupTransport() (io.ReadWriteCloser, error) {
	if j.a.role == protocol.RoleWindows {
		return j.setupWindowsTransport()
	}
	return j.setupUbuntuTransport()
}

func (j *job) setupWindowsTransport() (io.ReadWriteCloser, error) {
	j.a.log.Debug("windows transport setup", "job", j.ID, "attempt", j.attempt, "use_relay", j.useRelay, "relay_allowed", j.a.relayAllowed(), "udp_ready", j.a.isUDPReady())
	if j.useRelay {
		if !j.a.relayAllowed() {
			return nil, failClass(protocol.RetryClassNetwork, errors.New("公网流量转发已关闭"))
		}
		// relay_switch is kept as a compatibility signal for older Ubuntu
		// clients. New clients already know the mode from use_relay.
		if err := j.a.sendToPeer(protocol.TypeRelaySwitch, "", j.ID, map[string]string{"reason": "p2p_retry_exhausted"}); err != nil {
			return nil, failClass(protocol.RetryClassNetwork, err)
		}
		j.setMode(modeRelay, relayWarning)
		tr, err := j.connectRelay()
		if err != nil {
			return nil, failClass(protocol.RetryClassNetwork, err)
		}
		return tr, nil
	}

	if j.a.udp == nil {
		if !j.a.relayAllowed() {
			return nil, permanent(errors.New("UDP 不可用，且未启用公网流量转发"))
		}
		return nil, failClass(protocol.RetryClassP2P, errors.New("UDP 不可用"))
	}
	if !j.a.isUDPReady() {
		return nil, failClass(protocol.RetryClassP2P, errors.New("UDP 尚未就绪"))
	}
	if err := j.sendP2PPrepare(); err != nil {
		return nil, failClass(protocol.RetryClassNetwork, err)
	}
	timeout := time.Duration(j.a.cfg.P2PTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var (
		punchCh     chan punchResult
		punchCancel context.CancelFunc
		ownConn     io.ReadWriteCloser
		peerReady   bool
	)
	cleanup := func() {
		stopPunch(punchCh, punchCancel)
		if ownConn != nil {
			_ = ownConn.Close()
		}
	}
	for {
		if ownConn != nil && peerReady {
			if err := j.a.sendToPeer(protocol.TypeP2PGo, "", j.ID, map[string]string{"ok": "1"}); err != nil {
				cleanup()
				return nil, failClass(protocol.RetryClassNetwork, err)
			}
			j.setMode(modeP2P, "")
			ss, err := secureStream(ownConn, j.keys)
			if err != nil {
				cleanup()
				return nil, permanent(err)
			}
			return ss, nil
		}
		select {
		case <-j.ctx.Done():
			cleanup()
			return nil, j.ctx.Err()
		case <-timer.C:
			if ownConn != nil && peerReady {
				continue
			}
			cleanup()
			return nil, failClass(protocol.RetryClassP2P, errors.New("P2P 打洞超时"))
		case r := <-punchCh:
			punchCh = nil
			punchCancel = nil
			if r.err != nil {
				cleanup()
				return nil, failClass(protocol.RetryClassP2P, fmt.Errorf("P2P 打洞失败: %w", r.err))
			}
			ownConn = r.conn
			j.a.log.Debug("windows P2P conn ready", "job", j.ID, "peer_ready", peerReady)
		case env := <-j.inbox:
			switch env.Type {
			case protocol.TypeP2PInfo:
				if punchCh != nil || ownConn != nil {
					continue
				}
				var d protocol.P2PInfoData
				if err := json.Unmarshal(env.Data, &d); err != nil {
					continue
				}
				j.a.log.Debug("windows got p2p_info", "job", j.ID, "session", d.SessionID, "candidates", d.Candidates)
				ch, cancel, err := j.startPunch(d.SessionID, d.Candidates)
				if err != nil {
					cleanup()
					return nil, failClass(protocol.RetryClassP2P, err)
				}
				punchCh, punchCancel = ch, cancel
			case protocol.TypeP2PReady:
				j.a.log.Debug("windows got p2p_ready", "job", j.ID, "from", env.From)
				if env.From == string(protocol.RoleUbuntu) {
					peerReady = true
				}
			case protocol.TypeJobReject:
				cleanup()
				return nil, rejectError(env)
			case protocol.TypeJobEnd:
				cleanup()
				_, e := jobEndFromEnvelope(env)
				return nil, e
			case protocol.TypeJobCancel:
				cleanup()
				return nil, errors.New("对端已取消任务")
			}
		}
	}
}

func (j *job) setupUbuntuTransport() (io.ReadWriteCloser, error) {
	j.a.log.Debug("ubuntu transport setup", "job", j.ID, "use_relay", j.useRelay, "udp_ready", j.a.isUDPReady())
	if j.useRelay {
		j.setMode(modeRelay, relayWarning)
		tr, err := j.connectRelay()
		if err != nil {
			return nil, failClass(protocol.RetryClassNetwork, err)
		}
		return tr, nil
	}
	if j.a.udp != nil && j.a.isUDPReady() {
		if err := j.sendP2PPrepare(); err != nil {
			return nil, failClass(protocol.RetryClassNetwork, err)
		}
	}
	timeout := time.Duration(j.a.cfg.P2PTimeoutSeconds)*time.Second + ubuntuSetupGraceTime
	if timeout <= ubuntuSetupGraceTime {
		timeout = 17 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var (
		punchCh     chan punchResult
		punchCancel context.CancelFunc
		ownConn     io.ReadWriteCloser
		readySent   bool
	)
	cleanup := func() {
		stopPunch(punchCh, punchCancel)
		if ownConn != nil {
			_ = ownConn.Close()
		}
	}
	for {
		select {
		case <-j.ctx.Done():
			cleanup()
			return nil, j.ctx.Err()
		case <-timer.C:
			cleanup()
			return nil, failClass(protocol.RetryClassP2P, errors.New("等待 P2P 建立超时"))
		case r := <-punchCh:
			punchCh = nil
			punchCancel = nil
			if r.err != nil {
				j.a.log.Warn("P2P punch attempt failed", "job", j.ID, "err", r.err)
				continue
			}
			ownConn = r.conn
			j.a.log.Debug("ubuntu P2P conn ready", "job", j.ID, "ready_sent", readySent)
			if !readySent {
				if err := j.a.sendToPeer(protocol.TypeP2PReady, "", j.ID, map[string]string{"ok": "1"}); err != nil {
					cleanup()
					return nil, failClass(protocol.RetryClassNetwork, err)
				}
				readySent = true
				j.a.log.Debug("ubuntu sent p2p_ready", "job", j.ID)
			}
		case env := <-j.inbox:
			switch env.Type {
			case protocol.TypeP2PInfo:
				if punchCh != nil || ownConn != nil {
					continue
				}
				var d protocol.P2PInfoData
				if err := json.Unmarshal(env.Data, &d); err != nil {
					continue
				}
				j.a.log.Debug("ubuntu got p2p_info", "job", j.ID, "session", d.SessionID, "candidates", d.Candidates)
				ch, cancel, err := j.startPunch(d.SessionID, d.Candidates)
				if err != nil {
					j.a.log.Warn("start punch failed", "job", j.ID, "err", err)
					continue
				}
				punchCh, punchCancel = ch, cancel
			case protocol.TypeP2PGo:
				if env.From != string(protocol.RoleWindows) {
					continue
				}
				if ownConn == nil {
					cleanup()
					return nil, errors.New("收到直连指令但 P2P 通道尚未建立")
				}
				j.setMode(modeP2P, "")
				ss, err := secureStream(ownConn, j.keys)
				if err != nil {
					cleanup()
					return nil, permanent(err)
				}
				return ss, nil
			case protocol.TypeRelaySwitch:
				if env.From != string(protocol.RoleWindows) {
					continue
				}
				cleanup()
				punchCh, punchCancel, ownConn = nil, nil, nil
				j.setMode(modeRelay, relayWarning)
				tr, err := j.connectRelay()
				if err != nil {
					return nil, failClass(protocol.RetryClassNetwork, err)
				}
				return tr, nil
			case protocol.TypeJobReject:
				cleanup()
				return nil, rejectError(env)
			case protocol.TypeJobEnd:
				cleanup()
				_, e := jobEndFromEnvelope(env)
				return nil, e
			case protocol.TypeJobCancel:
				cleanup()
				return nil, errors.New("对端已取消任务")
			}
		}
	}
}

func secureStream(rw io.ReadWriteCloser, keys *protocol.SessionKeys) (io.ReadWriteCloser, error) {
	if keys == nil {
		return nil, errors.New("missing session keys")
	}
	return secure.New(rw, keys.Send, keys.Recv)
}

func (j *job) verifySource(f *JobFile) error {
	st, err := os.Stat(f.LocalPath)
	if err != nil {
		return permanent(fmt.Errorf("源文件不可访问: %w", err))
	}
	if !st.Mode().IsRegular() {
		return permanent(errors.New("源文件不是普通文件"))
	}
	if st.Size() != f.Size || st.ModTime().UnixNano() != f.MTime {
		return permanent(errors.New("源文件在传输期间发生变化，请重新选择"))
	}
	return nil
}
