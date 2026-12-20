//go:build windows

package main

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"

	"p2p-transfer/internal/agent"
	"p2p-transfer/internal/protocol"
)

type fileRow struct {
	protocol.Entry
	checked bool
}

// fileModel is a native-backed table model with checkboxes.
type fileModel struct {
	walk.TableModelBase
	rows    []fileRow
	onCheck func(row int, entry protocol.Entry, checked bool)
}

func (m *fileModel) RowCount() int { return len(m.rows) }

func (m *fileModel) Value(row, col int) interface{} {
	e := m.rows[row].Entry
	switch col {
	case 0:
		if e.IsDir {
			return "▸ " + e.Name
		}
		return "  " + e.Name
	case 1:
		if e.IsDir {
			return ""
		}
		return formatBytes(e.Size)
	case 2:
		return time.Unix(0, e.MTime).Format("2006-01-02 15:04")
	default:
		return ""
	}
}

func (m *fileModel) Checked(row int) bool { return m.rows[row].checked }

func (m *fileModel) SetChecked(row int, checked bool) error {
	if row < 0 || row >= len(m.rows) {
		return nil
	}
	if m.rows[row].IsDir {
		// Directories are navigation only. Revert the visual check.
		m.rows[row].checked = false
		m.PublishRowChanged(row)
		return nil
	}
	m.rows[row].checked = checked
	if m.onCheck != nil {
		m.onCheck(row, m.rows[row].Entry, checked)
	}
	return nil
}

func (m *fileModel) reset(entries []protocol.Entry, selected map[string]protocol.Entry) {
	rows := make([]fileRow, 0, len(entries))
	for _, e := range entries {
		r := fileRow{Entry: e}
		if !e.IsDir {
			if _, ok := selected[e.Path]; ok {
				r.checked = true
			}
		}
		rows = append(rows, r)
	}
	m.rows = rows
	m.PublishRowsReset()
}

func (m *fileModel) syncSelection(selected map[string]protocol.Entry) {
	for i := range m.rows {
		_, ok := selected[m.rows[i].Path]
		m.rows[i].checked = ok && !m.rows[i].IsDir
	}
	m.PublishRowsReset()
}

type transferRequest struct {
	direction string
	paths     []string
}

type appUI struct {
	agent *agent.Agent
	log   *slog.Logger

	mw *walk.MainWindow

	winTable *walk.TableView
	ubuTable *walk.TableView

	winPathEdit *walk.LineEdit
	ubuPathEdit *walk.LineEdit

	winSendBtn *walk.PushButton
	ubuSendBtn *walk.PushButton
	winUpBtn   *walk.PushButton
	ubuUpBtn   *walk.PushButton
	cancelBtn  *walk.PushButton
	retryBtn   *walk.PushButton

	winSelLabel *walk.Label
	ubuSelLabel *walk.Label
	winMsgLabel *walk.Label
	ubuMsgLabel *walk.Label

	allowRelayCheck *walk.CheckBox
	relayHint       *walk.Label
	syncingRelay    bool

	chunkDelayEdit    *walk.NumberEdit
	syncingChunkDelay bool

	serverLabel *walk.Label
	peerLabel   *walk.Label
	modeLabel   *walk.Label

	jobStatusLabel *walk.Label
	warningLabel   *walk.Label
	jobFileLabel   *walk.Label
	jobTotalLabel  *walk.Label
	fileProgress   *walk.ProgressBar
	totalProgress  *walk.ProgressBar

	winModel *fileModel
	ubuModel *fileModel

	winListing *protocol.Listing
	ubuListing *protocol.Listing
	winPath    string
	ubuPath    string
	winSel     map[string]protocol.Entry
	ubuSel     map[string]protocol.Entry
	winGen     int
	ubuGen     int

	remoteLoaded bool
	lastReq      *transferRequest
	relayWarned  string
	lastConn     string

	speed speedMeter

	stopCh        chan struct{}
	closed        atomic.Bool
	pollScheduled atomic.Bool
	closeOnce     sync.Once
}

func newAppUI(a *agent.Agent, log *slog.Logger) (*appUI, error) {
	u := &appUI{
		agent:  a,
		log:    log,
		winSel: map[string]protocol.Entry{},
		ubuSel: map[string]protocol.Entry{},
		stopCh: make(chan struct{}),
	}
	u.winModel = &fileModel{}
	u.ubuModel = &fileModel{}
	u.winModel.onCheck = func(row int, e protocol.Entry, checked bool) {
		u.log.Debug("local selection changed", "row", row, "name", e.Name, "path", e.Path, "checked", checked)
		if checked {
			u.winSel[e.Path] = e
		} else {
			delete(u.winSel, e.Path)
		}
		u.updateButtons()
	}
	u.ubuModel.onCheck = func(row int, e protocol.Entry, checked bool) {
		u.log.Debug("remote selection changed", "row", row, "name", e.Name, "path", e.Path, "checked", checked)
		if checked {
			u.ubuSel[e.Path] = e
		} else {
			delete(u.ubuSel, e.Path)
		}
		u.updateButtons()
	}
	return u, nil
}

func (u *appUI) build() error {
	err := MainWindow{
		AssignTo: &u.mw,
		Title:    "P2P 文件传输 · Windows ↔ Ubuntu",
		Size:     Size{Width: 1280, Height: 860},
		MinSize:  Size{Width: 1000, Height: 700},
		Layout:   VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
		Children: []Widget{
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 24},
				Children: []Widget{
					Label{AssignTo: &u.serverLabel, Text: "服务器：连接中…"},
					Label{AssignTo: &u.peerLabel, Text: "Ubuntu：—"},
					Label{AssignTo: &u.modeLabel, Text: "模式：—"},
					Label{Text: "", StretchFactor: 1},
				},
			},
			Composite{
				StretchFactor: 1,
				Layout:        HBox{MarginsZero: true, Spacing: 8},
				Children: []Widget{
					GroupBox{
						Title:         "本机 · Windows",
						StretchFactor: 1,
						Layout:        VBox{Spacing: 6},
						Children: []Widget{
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 4},
								Children: []Widget{
									LineEdit{AssignTo: &u.winPathEdit, StretchFactor: 1},
									PushButton{Text: "前往", OnClicked: func() { u.goPath("windows") }},
									PushButton{Text: "主页", OnClicked: func() { u.goHome("windows") }},
									PushButton{AssignTo: &u.winUpBtn, Text: "上级", OnClicked: func() { u.goUp("windows") }},
									PushButton{Text: "刷新", OnClicked: func() { u.reload("windows") }},
								},
							},
							Label{AssignTo: &u.winMsgLabel, TextColor: walk.RGB(190, 40, 40), MinSize: Size{Height: 18}},
							TableView{
								AssignTo:                 &u.winTable,
								Model:                    u.winModel,
								CheckBoxes:               true,
								AlternatingRowBG:         true,
								NotSortableByHeaderClick: true,
								ColumnsOrderable:         false,
								StretchFactor:            1,
								MinSize:                  Size{Height: 240},
								Columns: []TableViewColumn{
									{Title: "名称", Width: 250},
									{Title: "大小", Width: 95, Alignment: AlignFar},
									{Title: "修改时间", Width: 145},
								},
							},
							Composite{
								Layout: HBox{MarginsZero: true},
								Children: []Widget{
									Label{AssignTo: &u.winSelLabel, Text: "已选 0 个文件", StretchFactor: 1},
									PushButton{AssignTo: &u.winSendBtn, Text: "传输到 Ubuntu →", MaxSize: Size{Width: 190}, OnClicked: u.startWindowsToUbuntu},
								},
							},
						},
					},
					GroupBox{
						Title:         "远端 · Ubuntu",
						StretchFactor: 1,
						Layout:        VBox{Spacing: 6},
						Children: []Widget{
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 4},
								Children: []Widget{
									LineEdit{AssignTo: &u.ubuPathEdit, StretchFactor: 1},
									PushButton{Text: "前往", OnClicked: func() { u.goPath("ubuntu") }},
									PushButton{Text: "主页", OnClicked: func() { u.goHome("ubuntu") }},
									PushButton{AssignTo: &u.ubuUpBtn, Text: "上级", OnClicked: func() { u.goUp("ubuntu") }},
									PushButton{Text: "刷新", OnClicked: func() { u.reload("ubuntu") }},
								},
							},
							Label{AssignTo: &u.ubuMsgLabel, TextColor: walk.RGB(190, 40, 40), MinSize: Size{Height: 18}},
							TableView{
								AssignTo:                 &u.ubuTable,
								Model:                    u.ubuModel,
								CheckBoxes:               true,
								AlternatingRowBG:         true,
								NotSortableByHeaderClick: true,
								ColumnsOrderable:         false,
								StretchFactor:            1,
								MinSize:                  Size{Height: 240},
								Columns: []TableViewColumn{
									{Title: "名称", Width: 250},
									{Title: "大小", Width: 95, Alignment: AlignFar},
									{Title: "修改时间", Width: 145},
								},
							},
							Composite{
								Layout: HBox{MarginsZero: true},
								Children: []Widget{
									Label{AssignTo: &u.ubuSelLabel, Text: "已选 0 个文件", StretchFactor: 1},
									PushButton{AssignTo: &u.ubuSendBtn, Text: "← 传输到 Windows", MaxSize: Size{Width: 190}, OnClicked: u.startUbuntuToWindows},
								},
							},
						},
					},
				},
			},
			GroupBox{
				Title:  "传输任务",
				Layout: VBox{Spacing: 5},
				Children: []Widget{
					Label{AssignTo: &u.warningLabel, Text: "", TextColor: walk.RGB(190, 40, 40), MinSize: Size{Height: 20}},
					Label{AssignTo: &u.jobStatusLabel, Text: "当前没有传输任务（在左右面板勾选文件后点击对应传输按钮）"},
					Label{AssignTo: &u.jobFileLabel, Text: "当前文件：—"},
					Label{AssignTo: &u.jobTotalLabel, Text: "总进度：0%"},
					ProgressBar{AssignTo: &u.fileProgress, MaxValue: 1000},
					ProgressBar{AssignTo: &u.totalProgress, MaxValue: 1000},
					Composite{
						Layout: HBox{MarginsZero: true, Spacing: 12},
						Children: []Widget{
							CheckBox{AssignTo: &u.allowRelayCheck, Text: "公网流量转发", OnCheckedChanged: u.allowRelayChanged},
							Label{AssignTo: &u.relayHint, Text: "未勾选：仅使用 P2P 直连；P2P 失败时只会自动重试，不会走公网转发", StretchFactor: 1},
						},
					},
					Composite{
						Layout: HBox{MarginsZero: true, Spacing: 8},
						Children: []Widget{
							Label{Text: "分片结束停滞："},
							NumberEdit{
								AssignTo:           &u.chunkDelayEdit,
								MinValue:           0,
								MaxValue:           float64(protocol.MaxChunkDelayMS),
								Decimals:           0,
								Increment:          10,
								SpinButtonsVisible: true,
								Suffix:             " ms",
								MinSize:            Size{Width: 120},
								OnValueChanged:     u.chunkDelayChanged,
							},
							Label{Text: "每 10 MiB 分片确认后等待；0 关闭；对下一次任务尝试生效", StretchFactor: 1},
						},
					},
					Composite{
						Layout: HBox{MarginsZero: true},
						Children: []Widget{
							PushButton{AssignTo: &u.cancelBtn, Text: "取消任务", MaxSize: Size{Width: 140}, OnClicked: u.cancelTransfer},
							PushButton{AssignTo: &u.retryBtn, Text: "重试上次", MaxSize: Size{Width: 140}, OnClicked: u.retryTransfer},
							Label{Text: "", StretchFactor: 1},
						},
					},
				},
			},
		},
	}.Create()
	if err != nil {
		return err
	}
	u.winTable.ItemActivated().Attach(func() { u.activateRow("windows") })
	u.ubuTable.ItemActivated().Attach(func() { u.activateRow("ubuntu") })
	u.winPathEdit.SetFocus()
	u.winUpBtn.SetEnabled(false)
	u.ubuUpBtn.SetEnabled(false)
	u.winSendBtn.SetEnabled(false)
	u.ubuSendBtn.SetEnabled(false)
	u.cancelBtn.SetEnabled(false)
	u.retryBtn.SetEnabled(false)
	st := u.agent.Status()
	u.syncRelayControl(st.AllowRelay)
	u.syncChunkDelayControl(st.ChunkDelayMS)
	return nil
}

func (u *appUI) syncChunkDelayControl(ms int) {
	if u.chunkDelayEdit == nil {
		return
	}
	u.syncingChunkDelay = true
	err := u.chunkDelayEdit.SetValue(float64(ms))
	u.syncingChunkDelay = false
	if err != nil {
		u.log.Warn("set chunk delay control", "err", err)
	}
}

func (u *appUI) chunkDelayChanged() {
	if u.syncingChunkDelay || u.chunkDelayEdit == nil {
		return
	}
	ms := int(u.chunkDelayEdit.Value())
	if err := u.agent.SetChunkDelayMS(ms); err != nil {
		u.log.Warn("persist chunk delay preference failed", "err", err)
	}
}

func (u *appUI) syncRelayControl(allow bool) {
	if u.allowRelayCheck == nil {
		return
	}
	if u.allowRelayCheck.Checked() != allow {
		u.syncingRelay = true
		u.allowRelayCheck.SetChecked(allow)
		u.syncingRelay = false
	}
	u.updateRelayHint(allow)
}

func (u *appUI) updateRelayHint(allow bool) {
	if u.relayHint == nil {
		return
	}
	if allow {
		setText(u.relayHint, "已勾选：P2P 重试仍失败后，改用公网流量转发（经服务器中继）")
	} else {
		setText(u.relayHint, "未勾选：仅使用 P2P 直连；P2P 失败时只会自动重试，不会走公网转发")
	}
}

func (u *appUI) allowRelayChanged() {
	if u.syncingRelay || u.allowRelayCheck == nil {
		return
	}
	allow := u.allowRelayCheck.Checked()
	if err := u.agent.SetAllowRelay(allow); err != nil {
		u.log.Warn("persist relay preference failed", "err", err)
	}
	u.updateRelayHint(allow)
	u.refresh()
}

func (u *appUI) run() error {
	if err := u.build(); err != nil {
		return err
	}
	// Show is also called from the Starting event. Some launchers (for
	// example a shortcut with SW_HIDE or a service-like parent) suppress the
	// first ShowWindow call; the second call inside the message loop makes
	// the native window reliably visible.
	u.mw.Starting().Attach(func() { u.mw.Show() })
	u.mw.Show()
	u.loadSide("windows", "")
	go u.pollLoop()
	u.mw.Run()
	u.closeOnce.Do(func() { close(u.stopCh) })
	u.closed.Store(true)
	return nil
}

func (u *appUI) pollLoop() {
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-u.stopCh:
			return
		case <-t.C:
			if u.closed.Load() {
				return
			}
			// A modal dialog blocks the UI message loop. Do not queue an
			// unbounded number of refresh callbacks behind it.
			if u.pollScheduled.CompareAndSwap(false, true) {
				u.mw.Synchronize(func() {
					u.pollScheduled.Store(false)
					if !u.closed.Load() {
						u.refresh()
					}
				})
			}
		}
	}
}

func (u *appUI) loadSide(side, path string) {
	if side == "windows" {
		u.winGen++
		gen := u.winGen
		setLabelUnchecked(u.winMsgLabel, "正在读取目录…")
		go func() {
			listing, err := u.agent.ListLocal(path)
			u.mw.Synchronize(func() {
				if gen != u.winGen || u.closed.Load() {
					return
				}
				u.applyListing("windows", listing, err)
			})
		}()
		return
	}
	u.ubuGen++
	gen := u.ubuGen
	setLabelUnchecked(u.ubuMsgLabel, "正在读取远端目录…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		listing, err := u.agent.ListRemote(ctx, path)
		u.mw.Synchronize(func() {
			if gen != u.ubuGen || u.closed.Load() {
				return
			}
			u.applyListing("ubuntu", listing, err)
		})
	}()
}

func (u *appUI) applyListing(side string, listing *protocol.Listing, err error) {
	if err != nil {
		if side == "windows" {
			setLabelUnchecked(u.winMsgLabel, "加载失败："+err.Error())
		} else {
			setLabelUnchecked(u.ubuMsgLabel, "加载失败："+err.Error())
		}
		return
	}
	if listing == nil {
		return
	}
	var firstEntries []string
	for i := 0; i < len(listing.Entries) && i < 8; i++ {
		firstEntries = append(firstEntries, listing.Entries[i].Name)
	}
	u.log.Debug("listing applied", "side", side, "path", listing.Path, "entries", len(listing.Entries), "first", firstEntries)
	if side == "windows" {
		u.winListing = listing
		u.winPath = listing.Path
		if e := u.winPathEdit.SetText(listing.Path); e != nil {
			u.log.Warn("set local path text", "err", e)
		}
		u.winModel.reset(listing.Entries, u.winSel)
		setText(u.winMsgLabel, "")
		if listing.Truncated {
			setLabelUnchecked(u.winMsgLabel, "目录条目过多，仅显示前 5000 项")
		}
		if u.winUpBtn != nil {
			u.winUpBtn.SetEnabled(listing.Parent != "")
		}
	} else {
		u.ubuListing = listing
		u.ubuPath = listing.Path
		if e := u.ubuPathEdit.SetText(listing.Path); e != nil {
			u.log.Warn("set remote path text", "err", e)
		}
		u.ubuModel.reset(listing.Entries, u.ubuSel)
		setText(u.ubuMsgLabel, "")
		if listing.Truncated {
			setLabelUnchecked(u.ubuMsgLabel, "目录条目过多，仅显示前 5000 项")
		}
		if u.ubuUpBtn != nil {
			u.ubuUpBtn.SetEnabled(listing.Parent != "")
		}
	}
	u.updateButtons()
}

func (u *appUI) goPath(side string) {
	if side == "windows" {
		u.loadSide("windows", u.winPathEdit.Text())
	} else {
		u.loadSide("ubuntu", u.ubuPathEdit.Text())
	}
}

func (u *appUI) goHome(side string) {
	if side == "windows" {
		if u.winListing != nil {
			u.loadSide("windows", u.winListing.Home)
		} else {
			u.loadSide("windows", "")
		}
		return
	}
	if u.ubuListing != nil {
		u.loadSide("ubuntu", u.ubuListing.Home)
	} else {
		u.loadSide("ubuntu", "")
	}
}

func (u *appUI) goUp(side string) {
	if side == "windows" {
		if u.winListing == nil || u.winListing.Parent == "" {
			return
		}
		u.loadSide("windows", u.winListing.Parent)
		return
	}
	if u.ubuListing == nil || u.ubuListing.Parent == "" {
		return
	}
	u.loadSide("ubuntu", u.ubuListing.Parent)
}

func (u *appUI) reload(side string) {
	if side == "windows" {
		u.loadSide("windows", u.winPath)
	} else {
		u.loadSide("ubuntu", u.ubuPath)
	}
}

func (u *appUI) activateRow(side string) {
	if side == "windows" {
		idx := u.winTable.CurrentIndex()
		if idx < 0 || idx >= len(u.winModel.rows) {
			return
		}
		e := u.winModel.rows[idx]
		if e.IsDir {
			u.loadSide("windows", e.Path)
		}
		return
	}
	idx := u.ubuTable.CurrentIndex()
	if idx < 0 || idx >= len(u.ubuModel.rows) {
		return
	}
	e := u.ubuModel.rows[idx]
	if e.IsDir {
		u.loadSide("ubuntu", e.Path)
	}
}

func (u *appUI) startWindowsToUbuntu() {
	paths := selectedPaths(u.winSel)
	if len(paths) == 0 {
		walk.MsgBox(u.mw, "提示", "请先在左侧勾选要传输的文件。", walk.MsgBoxIconInformation|walk.MsgBoxOK)
		return
	}
	u.beginTransfer(transferRequest{direction: protocol.DirectionWinToUbuntu, paths: paths})
}

func (u *appUI) startUbuntuToWindows() {
	paths := selectedPaths(u.ubuSel)
	if len(paths) == 0 {
		walk.MsgBox(u.mw, "提示", "请先在右侧勾选要传输的文件。", walk.MsgBoxIconInformation|walk.MsgBoxOK)
		return
	}
	u.beginTransfer(transferRequest{direction: protocol.DirectionUbuntuToWin, paths: paths})
}

func selectedPaths(sel map[string]protocol.Entry) []string {
	out := make([]string, 0, len(sel))
	for p := range sel {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (u *appUI) beginTransfer(req transferRequest) {
	if err := u.agent.StartTransfer(req.direction, req.paths); err != nil {
		walk.MsgBox(u.mw, "无法开始传输", err.Error(), walk.MsgBoxIconWarning|walk.MsgBoxOK)
		return
	}
	cp := req
	u.lastReq = &cp
	u.relayWarned = ""
	u.speed.reset()
}

func (u *appUI) retryTransfer() {
	// A waiting operation can be retried immediately instead of waiting for
	// the current backoff. Otherwise start a fresh operation for the last
	// selection.
	if u.agent.RetryNow() {
		return
	}
	if u.lastReq == nil {
		return
	}
	u.beginTransfer(*u.lastReq)
}

func (u *appUI) cancelTransfer() {
	if err := u.agent.CancelActiveTransfer(); err != nil {
		walk.MsgBox(u.mw, "取消失败", err.Error(), walk.MsgBoxIconWarning|walk.MsgBoxOK)
	}
}

func (u *appUI) clearSelection(side string) {
	if side == "windows" {
		u.winSel = map[string]protocol.Entry{}
		u.winModel.syncSelection(u.winSel)
	} else {
		u.ubuSel = map[string]protocol.Entry{}
		u.ubuModel.syncSelection(u.ubuSel)
	}
	u.updateButtons()
}

func jobActive(status string) bool {
	return status == "preparing" || status == "connecting" || status == "transferring"
}

func (u *appUI) setStatusLabel(l *walk.Label, text string, color walk.Color) {
	if l == nil {
		return
	}
	if l.Text() != text {
		_ = l.SetText(text)
	}
	l.SetTextColor(color)
}

func setText(l *walk.Label, text string) {
	if l != nil && l.Text() != text {
		_ = l.SetText(text)
	}
}

func setLabelUnchecked(l *walk.Label, text string) {
	setText(l, text)
}

func (u *appUI) refresh() {
	st := u.agent.Status()
	u.syncRelayControl(st.AllowRelay)

	connText := "服务器：连接中…"
	connColor := walk.RGB(190, 110, 0)
	switch st.ConnState {
	case agent.ConnConnected:
		connText = "服务器：已连接"
		connColor = walk.RGB(0, 130, 60)
	case agent.ConnAuthFailed:
		connText = "服务器：认证失败"
		connColor = walk.RGB(190, 40, 40)
		if st.ConnMessage != "" {
			connText += "（" + shortText(st.ConnMessage, 90) + "）"
		}
	case agent.ConnSlotBusy:
		connText = "服务器：角色槽位已占用"
		connColor = walk.RGB(190, 110, 0)
		if st.ConnMessage != "" {
			connText += "（" + shortText(st.ConnMessage, 60) + "）"
		}
	}
	u.setStatusLabel(u.serverLabel, connText, connColor)

	peerText := "Ubuntu：等待服务器连接"
	peerColor := walk.RGB(100, 100, 100)
	if st.ConnState == agent.ConnConnected {
		if st.PeerOnline {
			peerText = "Ubuntu：在线"
			peerColor = walk.RGB(0, 130, 60)
		} else {
			peerText = "Ubuntu：离线"
			peerColor = walk.RGB(190, 40, 40)
		}
	}
	u.setStatusLabel(u.peerLabel, peerText, peerColor)

	// A new control connection or a peer coming online triggers a remote
	// directory reload. While offline the old listing stays visible but all
	// transfer controls are disabled.
	if st.ConnState == agent.ConnConnected && st.PeerOnline {
		if !u.remoteLoaded {
			u.remoteLoaded = true
			u.loadSide("ubuntu", u.ubuPath)
		}
	} else {
		u.remoteLoaded = false
	}

	if st.ConnState == agent.ConnAuthFailed && u.lastConn != agent.ConnAuthFailed {
		walk.MsgBox(u.mw, "认证失败", "服务器拒绝了客户端认证。\n\n"+st.ConnMessage+"\n\n请检查 config.json 中的 password 与 server_url，然后重新启动客户端。此客户端不会自动重试错误密码。", walk.MsgBoxIconError|walk.MsgBoxOK)
	}
	u.lastConn = st.ConnState

	job := st.Job
	retry := st.Retry
	warning := ""
	jobText := "当前没有传输任务（在左右面板勾选文件后点击对应传输按钮）"
	fileText := "当前文件：—"
	totalText := "总进度：0%"
	var curVal, totalVal int
	active := false

	if job != nil {
		active = jobActive(job.Status)
		dir := "Windows → Ubuntu"
		if job.Direction == protocol.DirectionUbuntuToWin {
			dir = "Ubuntu → Windows"
		}
		statusText := job.Status
		switch job.Status {
		case "preparing":
			statusText = "正在准备…"
		case "connecting":
			if retry != nil && retry.UseRelay {
				statusText = "正在连接公网流量转发…"
			} else {
				statusText = "正在打洞建立 P2P 直连…"
			}
		case "transferring":
			statusText = "正在传输…"
		case "completed":
			statusText = "传输完成"
		case "failed":
			statusText = "传输失败"
		case "cancelled":
			statusText = "已取消"
		}
		if retry != nil && !active && job.Status != "completed" {
			statusText = "自动重试中"
			switch retry.Waiting {
			case "backoff":
				if !retry.NextAttemptAt.IsZero() {
					secs := int(time.Until(retry.NextAttemptAt).Seconds() + 0.999)
					if secs < 0 {
						secs = 0
					}
					statusText += fmt.Sprintf("（第 %d 次，%d 秒后）", retry.Attempt, secs)
				}
			case "peer":
				statusText += "（等待 Ubuntu 上线）"
			case "server":
				statusText += "（等待服务器连接）"
			case "peer_busy":
				statusText += "（等待对端结束上一任务）"
			case "attempt":
				statusText += "（等待本次尝试结束）"
			}
		} else if retry != nil && retry.Attempt > 1 {
			statusText += fmt.Sprintf("（第 %d 次尝试）", retry.Attempt)
		}
		jobText = fmt.Sprintf("任务：%s  ·  %s", dir, statusText)
		if retry != nil && !active && job.Status != "completed" {
			if retry.LastError != "" {
				jobText += "  —  " + shortText(retry.LastError, 150)
			}
			jobText += "（断点已保留，将自动续传）"
		} else if job.Error != "" && (job.Status == "failed" || job.Status == "cancelled") {
			jobText += "  —  " + shortText(job.Error, 150)
			if job.Status == "failed" {
				jobText += "（断点已保留，可重试续传）"
			}
		}
		if job.Warning != "" {
			warning = "⚠ " + job.Warning
		}
		if warning == "" && retry != nil && !st.AllowRelay && retry.P2PFailures > 0 {
			warning = "⚠ 未勾选“公网流量转发”：仅使用 P2P 自动重试，不会经公网服务器转发"
		}
		if warning == "" && retry != nil && st.AllowRelay && retry.P2PFailures >= 2 {
			warning = "⚠ P2P 连续失败；下一次尝试将使用公网流量转发"
		}
		if job.CurrentName != "" {
			fileText = fmt.Sprintf("当前文件：%s （%s / %s）", job.CurrentName, formatBytes(job.CurrentDone), formatBytes(job.CurrentTotal))
		} else if len(job.Files) > 0 {
			fileText = "当前文件：等待接收方确认…"
		}
		doneFiles := 0
		for _, f := range job.Files {
			if f.Status == "done" {
				doneFiles++
			}
		}
		if job.BytesTotal > 0 {
			totalVal = clamp1000(job.BytesDone, job.BytesTotal)
		}
		if job.Status == "completed" {
			totalVal = 1000
			if curVal == 0 {
				curVal = 1000
			}
		}
		if job.CurrentTotal > 0 {
			curVal = clamp1000(job.CurrentDone, job.CurrentTotal)
		}
		if job.Status == "completed" {
			curVal = 1000
		}
		if active {
			u.speed.update(job.ID, job.RunBytesDone, time.Now())
		}
		totalText = fmt.Sprintf("总进度：%d%%（%s / %s）  文件：%d/%d", percent(totalVal), formatBytes(job.BytesDone), formatBytes(job.BytesTotal), doneFiles, len(job.Files))
		if active && u.speed.bps > 0 {
			totalText += "  速度：约 " + formatMbps(u.speed.bps) + "（" + formatSpeed(u.speed.bps) + "）"
		}
		if len(job.Files) == 0 && job.Status != "completed" {
			totalText = "总进度：等待任务描述…"
		}

		modeText := "模式：—"
		modeColor := walk.RGB(100, 100, 100)
		switch job.Mode {
		case "p2p":
			modeText = "模式：P2P 直连"
			modeColor = walk.RGB(0, 130, 60)
		case "relay":
			modeText = "模式：公网中继"
			modeColor = walk.RGB(190, 110, 0)
		default:
			if active {
				modeText = "模式：准备中"
			}
		}
		if retry != nil && !active {
			if retry.UseRelay {
				modeText = "模式：准备使用公网流量转发"
				modeColor = walk.RGB(190, 110, 0)
			} else {
				modeText = "模式：P2P 自动重试"
				modeColor = walk.RGB(190, 110, 0)
			}
		}
		u.setStatusLabel(u.modeLabel, modeText, modeColor)

		// A modal reminder once per operation when relay is actually used;
		// repeated automatic retries must not keep popping dialogs.
		warnKey := job.ID
		if retry != nil {
			warnKey = retry.ID
		}
		if job.Warning != "" && job.Mode == "relay" && warnKey != u.relayWarned {
			u.relayWarned = warnKey
			walk.MsgBox(u.mw, "使用公网流量转发", job.Warning+"\n\n文件将通过公网服务器中继传输，速度可能较慢。", walk.MsgBoxIconWarning|walk.MsgBoxOK)
		}

		// Successful completion clears the source pane's selection; failed
		// and cancelled jobs keep it so the buttons and retry action work.
		if job.Status == "completed" && u.lastReq != nil {
			if u.lastReq.direction == protocol.DirectionWinToUbuntu {
				u.clearSelection("windows")
			} else {
				u.clearSelection("ubuntu")
			}
			u.lastReq = nil
		}
	} else {
		if retry != nil {
			jobText = "任务：自动重试准备中"
			if retry.LastError != "" {
				jobText += "  —  " + shortText(retry.LastError, 150)
			}
			if retry.UseRelay {
				u.setStatusLabel(u.modeLabel, "模式：准备使用公网流量转发", walk.RGB(190, 110, 0))
			} else {
				u.setStatusLabel(u.modeLabel, "模式：P2P 自动重试", walk.RGB(190, 110, 0))
			}
		} else {
			u.setStatusLabel(u.modeLabel, "模式：—", walk.RGB(100, 100, 100))
		}
	}

	if warning != "" {
		setText(u.warningLabel, warning)
	} else {
		setText(u.warningLabel, "")
	}
	setText(u.jobStatusLabel, jobText)
	setText(u.jobFileLabel, fileText)
	setText(u.jobTotalLabel, totalText)
	if u.fileProgress != nil {
		u.fileProgress.SetValue(curVal)
	}
	if u.totalProgress != nil {
		u.totalProgress.SetValue(totalVal)
	}

	u.updateButtons()
}

func (u *appUI) updateButtons() {
	if u.winSendBtn == nil {
		return
	}
	st := u.agent.Status()
	activeJob := st.Job != nil && jobActive(st.Job.Status)
	retryActive := st.Retry != nil
	busy := activeJob || retryActive
	online := st.ConnState == agent.ConnConnected && st.PeerOnline
	u.winSendBtn.SetEnabled(online && !busy && len(u.winSel) > 0)
	u.ubuSendBtn.SetEnabled(online && !busy && len(u.ubuSel) > 0)
	u.cancelBtn.SetEnabled(activeJob || retryActive)
	pendingRetry := retryActive && !activeJob
	retry := pendingRetry || (u.lastReq != nil && !busy && online && st.Job != nil &&
		(st.Job.Status == "failed" || st.Job.Status == "cancelled"))
	u.retryBtn.SetEnabled(retry)
	if pendingRetry {
		u.retryBtn.SetText("立即重试")
	} else {
		u.retryBtn.SetText("重试上次")
	}
	setText(u.winSelLabel, fmt.Sprintf("已选 %d 个文件", len(u.winSel)))
	setText(u.ubuSelLabel, fmt.Sprintf("已选 %d 个文件", len(u.ubuSel)))
}

func shortText(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func percent(v int) int {
	if v < 0 {
		return 0
	}
	if v > 1000 {
		return 100
	}
	return v / 10
}

func clamp1000(done, total int64) int {
	if total <= 0 {
		return 0
	}
	if done < 0 {
		done = 0
	}
	if done > total {
		done = total
	}
	v := int(done * 1000 / total)
	if v < 0 {
		return 0
	}
	if v > 1000 {
		return 1000
	}
	return v
}

func formatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	v := float64(n)
	idx := -1
	for v >= unit && idx < len(units)-1 {
		v /= unit
		idx++
	}
	return fmt.Sprintf("%.1f %s", v, units[idx])
}
