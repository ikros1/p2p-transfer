package agent

import (
	"errors"
	"io"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"p2p-transfer/internal/secure"
)

// wsStream turns the server relay's binary WebSocket frames into a reliable
// byte stream. The server preserves frame order and does not inspect payloads.
type wsStream struct {
	conn   *websocket.Conn
	wmu    sync.Mutex
	rmu    sync.Mutex
	buf    []byte
	off    int
	closed bool
}

func newWSStream(conn *websocket.Conn) *wsStream { return &wsStream{conn: conn} }

func (w *wsStream) Read(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	for {
		if w.off < len(w.buf) {
			n := copy(p, w.buf[w.off:])
			w.off += n
			if w.off == len(w.buf) {
				w.buf, w.off = nil, 0
			}
			return n, nil
		}
		if w.closed {
			return 0, io.EOF
		}
		mt, data, err := w.conn.ReadMessage()
		if err != nil {
			return 0, err
		}
		if mt != websocket.BinaryMessage {
			continue
		}
		w.buf = data
		w.off = 0
	}
}

func (w *wsStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	if err := w.conn.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsStream) Close() error {
	w.rmu.Lock()
	w.closed = true
	w.rmu.Unlock()
	return w.conn.Close()
}

func (j *job) connectRelay() (io.ReadWriteCloser, error) {
	ctrl := j.a.currentCtrl()
	if ctrl == nil {
		return nil, errors.New("未连接到服务器")
	}
	token := ctrl.authOK.RelayToken
	if token == "" {
		return nil, errors.New("服务器未下发中继凭据")
	}
	conn, _, err := dialAuthenticated(j.ctx, j.a.cfg, j.a.role, "relay", j.ID, token)
	if err != nil {
		return nil, err
	}
	ws := newWSStream(conn)
	ss, err := secure.New(ws, j.keys.Send, j.keys.Recv)
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	if err := j.ctx.Err(); err != nil {
		_ = ss.Close()
		return nil, err
	}
	return ss, nil
}
