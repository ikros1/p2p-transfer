package udpnet

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

const (
	kcpMTU    = 1350
	kcpWindow = 1024 // segments
	maxKCPMsg = 64 * 1024
)

// KCPConn adapts a kcp.KCP state machine to an io.ReadWriteCloser. Each Write
// becomes one or more KCP messages; Read presents a concatenated byte stream
// (KCP message boundaries are deliberately hidden).
type KCPConn struct {
	id   [16]byte
	kcp  *kcp.KCP
	send func([]byte) error

	mu            sync.Mutex
	cond          *sync.Cond
	closed        bool
	readBuf       []byte
	readOff       int
	readDeadline  time.Time
	writeDeadline time.Time
	window        int

	stopCh    chan struct{}
	stopOnce  sync.Once
	onClose   func()
	closeOnce sync.Once
	closeErr  error
}

func newKCPConn(id [16]byte, output func([]byte) error) *KCPConn {
	c := &KCPConn{
		id:     id,
		send:   output,
		stopCh: make(chan struct{}),
		window: kcpWindow,
	}
	c.cond = sync.NewCond(&c.mu)
	conv := binary.LittleEndian.Uint32(id[:4])
	c.kcp = kcp.NewKCP(conv, func(buf []byte, size int) {
		if c.send != nil && size > 0 && size <= len(buf) {
			_ = c.send(buf[:size])
		}
	})
	c.kcp.SetMtu(kcpMTU)
	c.kcp.WndSize(kcpWindow, kcpWindow)
	c.kcp.NoDelay(1, 10, 2, 1)
	go c.tick()
	return c
}

func (c *KCPConn) tick() {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-t.C:
			c.mu.Lock()
			if !c.closed {
				c.kcp.Update()
				c.cond.Broadcast()
			}
			c.mu.Unlock()
		}
	}
}

func (c *KCPConn) input(data []byte) {
	c.mu.Lock()
	if !c.closed {
		if ret := c.kcp.Input(data, kcp.IKCP_PACKET_REGULAR, true); ret != 0 {
			// KCP input errors are normally malformed/duplicate packets; the
			// stream recovers through retransmission.
			_ = ret
		}
		c.cond.Broadcast()
	}
	c.mu.Unlock()
}

func (c *KCPConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if c.readOff < len(c.readBuf) {
			n := copy(p, c.readBuf[c.readOff:])
			c.readOff += n
			if c.readOff == len(c.readBuf) {
				c.readBuf, c.readOff = nil, 0
			}
			return n, nil
		}
		if c.closed {
			if c.closeErr != nil {
				return 0, c.closeErr
			}
			return 0, io.EOF
		}
		if !c.readDeadline.IsZero() && time.Now().After(c.readDeadline) {
			return 0, timeoutError{}
		}
		if size := c.kcp.PeekSize(); size >= 0 {
			buf := make([]byte, size)
			n := c.kcp.Recv(buf)
			if n <= 0 {
				c.cond.Wait()
				continue
			}
			c.readBuf = buf[:n]
			c.readOff = 0
			continue
		}
		c.cond.Wait()
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func (c *KCPConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxKCPMsg {
			n = maxKCPMsg
		}
		if err := c.writeMessage(p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *KCPConn) writeMessage(p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if c.closed {
			if c.closeErr != nil {
				return c.closeErr
			}
			return io.ErrClosedPipe
		}
		if !c.writeDeadline.IsZero() && time.Now().After(c.writeDeadline) {
			return timeoutError{}
		}
		if c.kcp.WaitSnd() < c.window {
			break
		}
		c.cond.Wait()
	}
	if ret := c.kcp.Send(p); ret < 0 {
		return errors.New("kcp send failed")
	}
	c.cond.Broadcast()
	return nil
}

// CloseGraceful waits until KCP has received acknowledgements for all
// outgoing data before closing. This prevents the final protocol frames
// (file_done/job acknowledgements) from being lost when the receiver closes
// immediately after sending them. KCP ACKs are still processed by the socket
// reader while this waits.
func (c *KCPConn) CloseGraceful(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	c.mu.Lock()
	for !c.closed && c.kcp.WaitSnd() > 0 && time.Now().Before(deadline) {
		c.cond.Wait()
	}
	c.mu.Unlock()
	return c.Close()
}

func (c *KCPConn) Close() error {
	c.closeWithErr(nil)
	return nil
}

// Fail terminates the connection with a terminal error that blocked readers
// and writers observe. It is used by the peer-liveness watchdog so a silently
// black-holed NAT path cannot leave a transfer waiting forever.
func (c *KCPConn) Fail(err error) {
	if err == nil {
		err = io.EOF
	}
	c.closeWithErr(err)
}

func (c *KCPConn) closeWithErr(err error) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.closeErr = err
		c.cond.Broadcast()
		c.mu.Unlock()
		c.stopOnce.Do(func() { close(c.stopCh) })
		if c.onClose != nil {
			c.onClose()
		}
	})
}

func (c *KCPConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *KCPConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (c *KCPConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline, c.writeDeadline = t, t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *KCPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *KCPConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}
