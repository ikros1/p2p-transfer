package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/gorilla/websocket"

	"p2p-transfer/internal/protocol"
	"p2p-transfer/internal/udpnet"
)

// jobError attaches a retry class to an error that ends a job attempt.
type jobError struct {
	class string
	err   error
}

func (e *jobError) Error() string {
	if e == nil || e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *jobError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func failClass(class string, err error) error {
	if err == nil {
		return nil
	}
	return &jobError{class: class, err: err}
}

// permanentError marks an error an automatic retry cannot fix (source file
// changed, local disk failure, invalid protocol message, and so on).
type permanentError struct {
	err error
}

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

func permanent(err error) error {
	if err == nil {
		return nil
	}
	var pe *permanentError
	if errors.As(err, &pe) {
		return err
	}
	return &permanentError{err: err}
}

func isPermanent(err error) bool {
	var pe *permanentError
	return errors.As(err, &pe)
}

func isNetworkLike(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	var ce *websocket.CloseError
	if errors.As(err, &ce) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"未连接到服务器", "客户端已关闭", "连接断开", "对端客户端已离线",
		"对端已离线", "i/o timeout", "connection reset", "broken pipe",
		"use of closed network connection", "websocket", "unexpected eof",
		"failed to read", "failed to write",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// retryClassForError maps a job error to the class the Windows retry loop
// uses. mode is the transport that was active when the attempt failed.
func retryClassForError(err error, mode string) string {
	if err == nil {
		return ""
	}
	var je *jobError
	if errors.As(err, &je) {
		return je.class
	}
	if isPermanent(err) {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return ""
	}
	if errors.Is(err, udpnet.ErrPeerIdle) {
		return protocol.RetryClassP2P
	}
	if isNetworkLike(err) {
		if mode == modeP2P {
			return protocol.RetryClassP2P
		}
		return protocol.RetryClassNetwork
	}
	switch mode {
	case modeP2P:
		return protocol.RetryClassP2P
	case modeRelay:
		return protocol.RetryClassNetwork
	}
	return ""
}
