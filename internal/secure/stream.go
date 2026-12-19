// Package secure implements the per-job AES-256-GCM record layer used on top
// of both KCP and the WebSocket relay. Direction-specific keys are derived
// from the X25519 handshake; sequence numbers are implicit because both
// underlying transports are reliable and ordered.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const maxPlainRecord = 32 * 1024

// Stream wraps a reliable byte stream in length-prefixed AEAD records.
type Stream struct {
	rw       io.ReadWriteCloser
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD

	wmu sync.Mutex
	rmu sync.Mutex

	sendSeq uint64
	recvSeq uint64

	readBuf []byte
	readOff int
	closed  bool
}

// New creates a record stream. sendKey protects bytes written by this side;
// recvKey opens bytes received from the peer. Both keys must be 32 bytes.
func New(rw io.ReadWriteCloser, sendKey, recvKey []byte) (*Stream, error) {
	sendAEAD, err := newAEAD(sendKey)
	if err != nil {
		return nil, err
	}
	recvAEAD, err := newAEAD(recvKey)
	if err != nil {
		return nil, err
	}
	return &Stream{rw: rw, sendAEAD: sendAEAD, recvAEAD: recvAEAD}, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("AES-256-GCM key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonce(seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

// Write encrypts p as one or more records and writes them to the underlying
// stream. The underlying stream may split them into transport units.
func (s *Stream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxPlainRecord {
			n = maxPlainRecord
		}
		sealed := s.sendAEAD.Seal(nil, nonce(s.sendSeq), p[:n], nil)
		s.sendSeq++
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(sealed)))
		if err := writeFull(s.rw, hdr[:]); err != nil {
			return total, err
		}
		if err := writeFull(s.rw, sealed); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// Read returns authenticated plaintext. A record is decrypted in full before
// any of its bytes are exposed.
func (s *Stream) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for {
		if s.readOff < len(s.readBuf) {
			n := copy(p, s.readBuf[s.readOff:])
			s.readOff += n
			if s.readOff == len(s.readBuf) {
				s.readBuf, s.readOff = nil, 0
			}
			return n, nil
		}
		var hdr [4]byte
		if _, err := io.ReadFull(s.rw, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint32(hdr[:]))
		if n < s.recvAEAD.Overhead() || n > maxPlainRecord+s.recvAEAD.Overhead() {
			return 0, errors.New("invalid encrypted record length")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(s.rw, ct); err != nil {
			return 0, err
		}
		pt, err := s.recvAEAD.Open(ct[:0], nonce(s.recvSeq), ct, nil)
		if err != nil {
			return 0, errors.New("message authentication failed")
		}
		s.recvSeq++
		s.readBuf = pt
		s.readOff = 0
	}
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (s *Stream) Close() error {
	s.wmu.Lock()
	s.closed = true
	s.wmu.Unlock()
	return s.rw.Close()
}

// ForceClose closes the underlying transport without waiting for an
// in-flight Write to release the write mutex. It is used for cancellation:
// closing the raw KCP/relay connection unblocks a writer that is waiting for
// flow-control window space, which would otherwise hold the write mutex and
// deadlock a normal Close.
func (s *Stream) ForceClose() error {
	return s.rw.Close()
}

// CloseGraceful lets transports with acknowledgements (KCP) flush pending
// data before closing. The relay just closes its WebSocket normally.
func (s *Stream) CloseGraceful(timeout time.Duration) error {
	s.wmu.Lock()
	s.closed = true
	s.wmu.Unlock()
	if gc, ok := s.rw.(interface{ CloseGraceful(time.Duration) error }); ok {
		return gc.CloseGraceful(timeout)
	}
	return s.rw.Close()
}
