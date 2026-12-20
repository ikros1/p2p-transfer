// Package agent implements the shared Windows/Ubuntu transfer engine: control
// connection, UDP punching, KCP, relay fallback, directory browsing and the
// resumable 10 MiB chunk protocol.
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"p2p-transfer/internal/config"
	"p2p-transfer/internal/protocol"
	"p2p-transfer/internal/udpnet"
)

const (
	ConnConnected   = "connected"
	ConnConnecting  = "connecting"
	ConnAuthFailed  = "auth_failed"
	ConnSlotBusy    = "slot_busy"
	ConnConfigError = "config_error"
)

// FileProgress is one row in the UI's transfer list.
type FileProgress struct {
	Name   string
	Size   int64
	Done   int64
	Status string
}

// JobSnapshot is a thread-safe copy of the current or last job.
type JobSnapshot struct {
	ID           string
	Direction    string
	Status       string
	Error        string
	Warning      string
	Mode         string
	CurrentIndex int
	CurrentName  string
	CurrentDone  int64
	CurrentTotal int64
	BytesDone    int64
	// RunBytesDone excludes bytes restored from an earlier resume. It is the
	// only counter suitable for measuring this run's transfer speed.
	RunBytesDone int64
	BytesTotal   int64
	Files        []FileProgress
	UpdatedAt    time.Time
}

// RetryStatus describes the Windows operation-level automatic retry loop.
type RetryStatus struct {
	ID            string
	Active        bool
	Attempt       int
	P2PFailures   int
	UseRelay      bool
	NextAttemptAt time.Time
	Waiting       string
	LastError     string
}

// Status is the full UI state.
type Status struct {
	Role         string
	ServerURL    string
	ConnState    string
	ConnMessage  string
	PeerOnline   bool
	AllowRelay   bool
	ChunkDelayMS int
	Retry        *RetryStatus
	Job          *JobSnapshot
}

// Agent is one client endpoint. Exactly one Agent runs per process.
type Agent struct {
	cfg  *config.Client
	role protocol.Role
	log  *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc

	udp   *udpnet.Socket
	state *stateStore

	// prefsMu serializes UI preference updates and their snapshot-based file
	// writes so one setting cannot overwrite a concurrent update to another.
	prefsMu sync.Mutex

	mu           sync.Mutex
	ctrl         *controlClient
	connState    string
	connMessage  string
	peerOnline   bool
	udpReady     bool
	allowRelay   bool
	chunkDelayMS int
	active       *job
	op           *transferOp
	last         *JobSnapshot
	listWaiters  map[string]chan protocol.Envelope
	closed       bool
	done         chan struct{}
	doneOnce     sync.Once
	// testRunJob replaces the real network job in unit tests of the retry
	// loop. It is nil in production.
	testRunJob func(*job) jobResult
}

// New creates an agent. Call Start to begin connecting.
func New(cfg *config.Client, role protocol.Role, log *slog.Logger) (*Agent, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	if log == nil {
		log = slog.Default()
	}
	if !role.Valid() {
		return nil, errors.New("invalid role")
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &Agent{
		cfg:          cfg,
		role:         role,
		log:          log,
		ctx:          ctx,
		cancel:       cancel,
		connState:    ConnConnecting,
		allowRelay:   cfg.RelayAllowed(),
		chunkDelayMS: protocol.DefaultChunkDelayMS,
		listWaiters:  map[string]chan protocol.Envelope{},
		done:         make(chan struct{}),
	}
	return a, nil
}

// Done is closed when the reconnect loop exits permanently (for example after
// an authentication rejection). The process deliberately stays alive in that
// state so a service manager does not restart it and repeat failed logins.
func (a *Agent) Done() <-chan struct{} { return a.done }

// Config returns the loaded config.
func (a *Agent) Config() *config.Client { return a.cfg }

// Role returns the fixed role.
func (a *Agent) Role() protocol.Role { return a.role }

func (a *Agent) ensureDirs() error {
	for _, d := range []string{a.cfg.ReceiveDir, filepath.Join(a.cfg.ReceiveDir, ".p2p-tmp"), a.cfg.StateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Start creates directories, binds the UDP socket and starts the reconnect
// loop. Authentication failures stop automatic reconnection to avoid
// repeatedly triggering fail2ban; network failures retry with backoff.
func (a *Agent) Start() error {
	if err := a.ensureDirs(); err != nil {
		return fmt.Errorf("prepare directories: %w", err)
	}
	a.state = newStateStore(a.cfg.StateDir)
	if p, err := loadUIPrefs(a.cfg.StateDir); err != nil {
		a.log.Warn("cannot read UI preferences; using defaults", "err", err)
	} else {
		a.mu.Lock()
		if p.AllowRelay != nil {
			a.allowRelay = *p.AllowRelay
		}
		if p.ChunkDelayMS != nil {
			a.chunkDelayMS = *p.ChunkDelayMS
		}
		a.mu.Unlock()
	}
	sock, err := udpnet.NewSocket(a.log.With("component", "udp"))
	if err != nil {
		// Relay still works without UDP. Continue so auth and relay are usable.
		a.log.Warn("bind UDP socket failed; peer-to-peer disabled", "err", err)
	} else {
		sock.SetLiveness(
			time.Duration(a.cfg.P2PKeepaliveSeconds)*time.Second,
			time.Duration(a.cfg.P2PIdleTimeoutSeconds)*time.Second,
		)
		a.udp = sock
	}
	go func() {
		a.run()
		a.doneOnce.Do(func() { close(a.done) })
	}()
	return nil
}

// Close stops networking and aborts any active job.
func (a *Agent) Close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	ctrl := a.ctrl
	a.ctrl = nil
	a.mu.Unlock()
	a.stopOperation("cancelled", "客户端已关闭")
	a.cancelActive("failed", "客户端已关闭", false, "")
	a.cancel()
	if ctrl != nil {
		ctrl.close()
	}
	if a.udp != nil {
		_ = a.udp.Close()
	}
}

func (a *Agent) currentCtrl() *controlClient {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ctrl
}

func (a *Agent) isUDPReady() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.udpReady && a.udp != nil
}

func (a *Agent) relayAllowed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allowRelay
}

// preferencesLocked snapshots both UI choices. The caller must hold a.mu.
func (a *Agent) preferencesLocked() uiPrefs {
	allow := a.allowRelay
	delay := a.chunkDelayMS
	return uiPrefs{AllowRelay: &allow, ChunkDelayMS: &delay}
}

// SetAllowRelay changes the public-relay permission at runtime, wakes any
// waiting operation, and persists the choice in state/prefs.json. Unchecking
// while a relay attempt is active aborts that attempt so no further public
// relay traffic is sent; the operation then retries over P2P only.
func (a *Agent) SetAllowRelay(v bool) error {
	a.prefsMu.Lock()
	a.mu.Lock()
	a.allowRelay = v
	op := a.op
	j := a.active
	prefs := a.preferencesLocked()
	a.mu.Unlock()
	err := saveUIPrefs(a.cfg.StateDir, prefs)
	a.prefsMu.Unlock()
	if !v && j != nil && (j.useRelay || j.snapshot().Mode == modeRelay) {
		j.abortWith(statusFailed, "用户关闭了公网流量转发", protocol.RetryClassNetwork)
	}
	if op != nil {
		op.notifyPolicy()
	}
	if err != nil {
		a.log.Warn("cannot persist relay preference", "err", err)
		return err
	}
	a.log.Info("relay permission changed", "allow_relay", v)
	return nil
}

// SetChunkDelayMS changes how long a sender pauses after each acknowledged
// 10 MiB chunk. New attempts snapshot the value; an attempt already running
// keeps its own snapshot. The choice is persisted alongside allow_relay.
func (a *Agent) SetChunkDelayMS(ms int) error {
	if err := protocol.ValidateChunkDelayMS(ms); err != nil {
		return fmt.Errorf("分片结束停滞时间必须在 0–%d 毫秒之间", protocol.MaxChunkDelayMS)
	}
	a.prefsMu.Lock()
	a.mu.Lock()
	a.chunkDelayMS = ms
	prefs := a.preferencesLocked()
	a.mu.Unlock()
	err := saveUIPrefs(a.cfg.StateDir, prefs)
	a.prefsMu.Unlock()
	if err != nil {
		a.log.Warn("cannot persist chunk delay preference", "err", err)
		return err
	}
	a.log.Info("chunk delay changed", "chunk_delay_ms", ms)
	return nil
}

// chunkDelay returns the current setting for a new job attempt.
func (a *Agent) chunkDelay() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.chunkDelayMS
}

func (a *Agent) setAuthStopped(reason string) {
	op := a.findOperation()
	if op != nil {
		op.stop(statusFailed, reason)
	}
	a.mu.Lock()
	j := a.active
	a.mu.Unlock()
	if j != nil {
		j.abortWith(statusFailed, reason, "")
	}
}

func (a *Agent) setConn(state, message string) {
	a.mu.Lock()
	a.connState = state
	a.connMessage = message
	a.mu.Unlock()
}

func (a *Agent) run() {
	backoff := 2 * time.Second
	for {
		if a.ctx.Err() != nil {
			return
		}
		a.setConn(ConnConnecting, "")
		conn, ok, err := dialAuthenticated(a.ctx, a.cfg, a.role, "control", "", "")
		if err != nil {
			if a.ctx.Err() != nil {
				return
			}
			var ar *authRejectedError
			if errors.As(err, &ar) {
				msg := "认证失败：" + ar.Message
				a.log.Error("server rejected authentication", "err", err)
				a.setConn(ConnAuthFailed, msg)
				a.setAuthStopped("服务器认证失败，已停止自动重试")
				// No retry: repeated wrong proofs would trigger fail2ban.
				return
			}
			var sb slotBusyError
			if errors.As(err, &sb) {
				a.setConn(ConnSlotBusy, "该角色已有客户端在线，等待原连接断开")
				sleepCtx(a.ctx, 3*time.Second)
				continue
			}
			a.log.Warn("connect to server failed", "err", err)
			sleepCtx(a.ctx, backoff)
			backoff *= 2
			if backoff > 10*time.Second {
				backoff = 10 * time.Second
			}
			continue
		}
		backoff = 2 * time.Second
		ctrl := newControlClient(conn, a.role, ok)
		a.mu.Lock()
		a.ctrl = ctrl
		a.connState = ConnConnected
		a.connMessage = ""
		a.peerOnline = ok.PeerOnline
		a.udpReady = false
		a.mu.Unlock()

		if udpAddr, cookie, has := ctrl.udpConfig(); has && a.udp != nil {
			if err := a.udp.Configure(udpAddr, cookie); err != nil {
				a.log.Warn("configure UDP rendezvous failed", "err", err)
			} else {
				a.mu.Lock()
				a.udpReady = true
				a.mu.Unlock()
			}
		}
		a.log.Info("connected to server", "role", a.role, "peer_online", ok.PeerOnline)

		err = a.readControl(ctrl)
		ctrl.close()
		a.mu.Lock()
		if a.ctrl == ctrl {
			a.ctrl = nil
		}
		a.peerOnline = false
		a.udpReady = false
		a.connState = ConnConnecting
		a.mu.Unlock()
		if a.udp != nil {
			a.udp.ClearServer()
		}
		a.cancelActive("failed", "与服务器连接断开", false, protocol.RetryClassNetwork)
		if a.ctx.Err() != nil {
			return
		}
		a.log.Warn("control connection lost", "err", err)
		sleepCtx(a.ctx, 2*time.Second)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (a *Agent) readControl(ctrl *controlClient) error {
	for {
		_, data, err := ctrl.conn.ReadMessage()
		if err != nil {
			return err
		}
		_ = ctrl.conn.SetReadDeadline(time.Now().Add(wsPongWait))
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		a.handleEnvelope(env)
	}
}

func (a *Agent) handleEnvelope(env protocol.Envelope) {
	switch env.Type {
	case protocol.TypePeerStatus:
		var d protocol.PeerStatusData
		if json.Unmarshal(env.Data, &d) == nil {
			a.mu.Lock()
			if d.Role == string(a.role.Other()) {
				a.peerOnline = d.Online
			}
			a.mu.Unlock()
			if !d.Online {
				a.cancelActive("failed", "对端客户端已离线", false, protocol.RetryClassNetwork)
			}
		}
	case protocol.TypePeerOffline:
		a.mu.Lock()
		a.peerOnline = false
		a.mu.Unlock()
		a.cancelActive("failed", "对端客户端已离线", false, protocol.RetryClassNetwork)
	case protocol.TypeListDirReq:
		go a.handleListRequest(env)
	case protocol.TypeListDirResp:
		a.deliverListResponse(env)
	case protocol.TypeServerCertUpdate:
		a.handleServerCertUpdate(env)
	case protocol.TypeJobRequest:
		if a.role == protocol.RoleUbuntu {
			go a.startIncomingJob(env)
		}
	default:
		if isJobEnvelope(env.Type) {
			a.routeJob(env)
		}
	}
}

func isJobEnvelope(typ string) bool {
	switch typ {
	case protocol.TypeJobOffer, protocol.TypeJobAccept, protocol.TypeJobReject,
		protocol.TypeJobCancel, protocol.TypeJobEnd, protocol.TypeP2PInfo,
		protocol.TypeP2PReady, protocol.TypeP2PGo, protocol.TypeRelaySwitch:
		return true
	}
	return false
}

func (a *Agent) routeJob(env protocol.Envelope) {
	a.mu.Lock()
	j := a.active
	a.mu.Unlock()
	if j == nil {
		return
	}
	if env.JobID != "" && env.JobID != j.ID {
		return
	}
	// Cancellation must wake a runner blocked in network I/O, not wait for
	// setup loops to poll the inbox.
	if env.Type == protocol.TypeJobCancel {
		j.abort("cancelled", "对端已取消任务")
		return
	}
	if env.Type == protocol.TypeJobEnd {
		var d protocol.JobEndData
		if json.Unmarshal(env.Data, &d) == nil && d.Status != "" && d.Status != "completed" {
			reason := d.Error
			if reason == "" {
				reason = "对端任务失败"
			}
			if d.Status == statusCancelled {
				j.abort("cancelled", reason)
			} else {
				j.abortWith("failed", reason, d.RetryClass)
			}
			return
		}
	}
	select {
	case j.inbox <- env:
	case <-j.ctx.Done():
	}
}

func (a *Agent) cancelActive(status, reason string, notify bool, class string) {
	a.mu.Lock()
	j := a.active
	a.mu.Unlock()
	if j == nil {
		return
	}
	if notify {
		_ = a.sendToPeer(protocol.TypeJobCancel, j.ID, j.ID, map[string]string{"reason": reason})
	}
	j.abortWith(status, reason, class)
}

func (a *Agent) currentJob() *job {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.active
}

func (a *Agent) sendToPeer(typ, id, jobID string, payload any) error {
	ctrl := a.currentCtrl()
	if ctrl == nil {
		return errors.New("未连接到服务器")
	}
	return ctrl.sendPayload(typ, id, jobID, a.role.Other(), payload)
}

// StartTransfer is called by the Windows UI. It creates one transfer
// operation whose attempts are retried automatically on transient failures.
func (a *Agent) StartTransfer(direction string, paths []string) error {
	a.log.Debug("start transfer requested", "role", a.role, "direction", direction, "paths", paths)
	if a.role != protocol.RoleWindows {
		return errors.New("只有 Windows 客户端可以发起传输")
	}
	if direction != protocol.DirectionWinToUbuntu && direction != protocol.DirectionUbuntuToWin {
		return errors.New("无效的传输方向")
	}
	if len(paths) == 0 {
		return errors.New("没有选择文件")
	}
	var sourceFiles []*JobFile
	if direction == protocol.DirectionWinToUbuntu {
		// Resolve once. Every retry reuses this identity and verifySource
		// detects a file that changed while the operation was running.
		files, err := resolveSourcePaths(protocol.RoleWindows, paths)
		if err != nil {
			return err
		}
		sourceFiles = files
	}
	a.mu.Lock()
	if a.active != nil || a.op != nil {
		a.mu.Unlock()
		return errors.New("已有传输任务正在进行或等待自动重试，请先取消")
	}
	if a.ctrl == nil {
		a.mu.Unlock()
		return errors.New("尚未连接到服务器")
	}
	if !a.peerOnline {
		a.mu.Unlock()
		return errors.New("Ubuntu 客户端不在线")
	}
	id, err := randomHex(16)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	op := newTransferOp(a, id, direction, paths, sourceFiles)
	a.op = op
	a.mu.Unlock()
	op.mu.Lock()
	op.waiting = "server"
	op.mu.Unlock()
	go a.runOperation(op)
	return nil
}

// CancelActiveTransfer cancels the current transfer operation, including a
// scheduled automatic retry even when no job attempt is active. Temporary
// files and resume state are kept.
func (a *Agent) CancelActiveTransfer() error {
	a.mu.Lock()
	j := a.active
	op := a.op
	a.mu.Unlock()
	if op == nil && j == nil {
		return errors.New("没有正在进行的传输")
	}
	if op != nil {
		op.stop("cancelled", "用户已取消任务")
	}
	if j != nil {
		_ = a.sendToPeer(protocol.TypeJobCancel, j.ID, j.ID, map[string]string{"reason": "用户取消"})
		j.abortWith("cancelled", "用户已取消任务", "")
	}
	return nil
}

func (a *Agent) startIncomingJob(env protocol.Envelope) {
	a.mu.Lock()
	if a.active != nil {
		a.mu.Unlock()
		_ = a.sendToPeer(protocol.TypeJobReject, env.ID, env.JobID, protocol.JobRejectData{Error: "对端正忙", RetryClass: protocol.RetryClassPeerBusy})
		return
	}
	a.mu.Unlock()
	if env.JobID == "" {
		return
	}
	var req protocol.JobRequestData
	if err := json.Unmarshal(env.Data, &req); err != nil {
		_ = a.sendToPeer(protocol.TypeJobReject, env.ID, env.JobID, protocol.JobRejectData{Error: "无效的任务请求"})
		return
	}
	if req.Direction != protocol.DirectionWinToUbuntu && req.Direction != protocol.DirectionUbuntuToWin {
		_ = a.sendToPeer(protocol.TypeJobReject, env.ID, env.JobID, protocol.JobRejectData{Error: "无效的传输方向"})
		return
	}
	delayMS, err := protocol.ResolveChunkDelayMS(req.ChunkDelayMS)
	if err != nil {
		_ = a.sendToPeer(protocol.TypeJobReject, env.ID, env.JobID, protocol.JobRejectData{Error: "无效的分片结束停滞时间"})
		return
	}
	source := req.Direction == protocol.DirectionUbuntuToWin
	j := newJob(a, env.JobID, req.Direction, source, nil, delayMS)
	j.useRelay = req.UseRelay
	a.mu.Lock()
	if a.active != nil {
		a.mu.Unlock()
		_ = a.sendToPeer(protocol.TypeJobReject, env.ID, env.JobID, protocol.JobRejectData{Error: "对端正忙", RetryClass: protocol.RetryClassPeerBusy})
		return
	}
	a.active = j
	a.mu.Unlock()
	j.setStatus("preparing", "")
	j.inbox <- env
	go a.runJob(j)
}

func (a *Agent) finishJob(j *job, status, errText string) JobSnapshot {
	snap := j.terminal(status, errText)
	a.mu.Lock()
	a.last = &snap
	if a.active == j {
		a.active = nil
	}
	a.mu.Unlock()
	return snap
}

// Status returns a copy of everything the UI needs.
func (a *Agent) Status() Status {
	a.mu.Lock()
	st := Status{
		Role:         string(a.role),
		ServerURL:    a.cfg.ServerURL,
		ConnState:    a.connState,
		ConnMessage:  a.connMessage,
		PeerOnline:   a.peerOnline,
		AllowRelay:   a.allowRelay,
		ChunkDelayMS: a.chunkDelayMS,
	}
	j := a.active
	last := a.last
	op := a.op
	a.mu.Unlock()
	if j != nil {
		s := j.snapshot()
		st.Job = &s
	} else if last != nil {
		cp := *last
		st.Job = &cp
	}
	if op != nil {
		rs := op.snapshot()
		st.Retry = &rs
	}
	return st
}

// ListLocal browses a directory on this machine. path=="" means home.
func (a *Agent) ListLocal(path string) (*protocol.Listing, error) {
	home, _ := os.UserHomeDir()
	return listDir(path, home)
}

// ListRemote asks the Ubuntu client for a directory listing.
func (a *Agent) ListRemote(ctx context.Context, path string) (*protocol.Listing, error) {
	if a.role != protocol.RoleWindows {
		return nil, errors.New("只有 Windows 客户端可以请求远端目录")
	}
	ctrl := a.currentCtrl()
	if ctrl == nil {
		return nil, errors.New("尚未连接到服务器")
	}
	a.mu.Lock()
	peerOnline := a.peerOnline
	a.mu.Unlock()
	if !peerOnline {
		return nil, errors.New("Ubuntu 客户端不在线")
	}
	id, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	ch := make(chan protocol.Envelope, 1)
	a.mu.Lock()
	a.listWaiters[id] = ch
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.listWaiters, id)
		a.mu.Unlock()
	}()
	if err := ctrl.sendPayload(protocol.TypeListDirReq, id, "", protocol.RoleUbuntu, protocol.ListDirReqData{Path: path}); err != nil {
		return nil, err
	}
	select {
	case env := <-ch:
		var d protocol.ListDirRespData
		if err := json.Unmarshal(env.Data, &d); err != nil {
			return nil, errors.New("远端目录响应无效")
		}
		if d.Error != "" {
			return nil, errors.New(d.Error)
		}
		if d.Listing == nil {
			return nil, errors.New("远端没有返回目录")
		}
		return d.Listing, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-a.ctx.Done():
		return nil, errors.New("客户端已关闭")
	}
}

func (a *Agent) deliverListResponse(env protocol.Envelope) {
	a.mu.Lock()
	ch := a.listWaiters[env.ID]
	a.mu.Unlock()
	if ch != nil {
		select {
		case ch <- env:
		default:
		}
	}
}

func (a *Agent) handleListRequest(env protocol.Envelope) {
	if a.role != protocol.RoleUbuntu {
		return
	}
	var req protocol.ListDirReqData
	if err := json.Unmarshal(env.Data, &req); err != nil {
		_ = a.sendToPeer(protocol.TypeListDirResp, env.ID, "", protocol.ListDirRespData{Error: "无效的目录请求"})
		return
	}
	listing, err := a.ListLocal(req.Path)
	resp := protocol.ListDirRespData{Listing: listing}
	if err != nil {
		resp.Error = err.Error()
	}
	_ = a.sendToPeer(protocol.TypeListDirResp, env.ID, "", resp)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
