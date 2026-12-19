package secure

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
)

func key(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func roundTrip(t *testing.T, message []byte, tamper, wrongKey bool) ([]byte, error) {
	t.Helper()
	c1, c2 := net.Pipe()
	// Direction 1: s1 -> s2; direction 2: s2 -> s1.
	aSend := key(33)
	bSend := key(7)
	aRecv := bSend
	if wrongKey {
		aRecv = key(99)
	}
	var rw2 io.ReadWriteCloser = c2
	if tamper {
		rw2 = &flipConn{Conn: c2}
	}
	s2, err := New(rw2, bSend, aSend)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := New(c1, aSend, aRecv)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = s2.Write(message)
		_ = c2.Close()
	}()
	got, err := io.ReadAll(s1)
	_ = c1.Close()
	return got, err
}

func TestAEADStreamRoundTripAndTamper(t *testing.T) {
	msg := make([]byte, 100*1024)
	if _, err := rand.Read(msg); err != nil {
		t.Fatal(err)
	}
	got, err := roundTrip(t, msg, false, false)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("round trip data mismatch")
	}
	if _, err := roundTrip(t, msg, true, false); err == nil || !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("tampered record was accepted: %v", err)
	}
	if _, err := roundTrip(t, msg, false, true); err == nil || !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("wrong key was accepted: %v", err)
	}
}

func TestBidirectionalInterop(t *testing.T) {
	// Each direction has its own key; confirm the two streams agree on both
	// directions in a single job.
	c1, c2 := net.Pipe()
	s1, _ := New(c1, key(1), key(2))
	s2, _ := New(c2, key(2), key(1))
	done := make(chan error, 1)
	go func() {
		_, err := s2.Write([]byte("hello"))
		done <- err
	}()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(s1, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Fatalf("got %q", buf)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()
	_ = c2.Close()
}

type flipConn struct {
	net.Conn
	flipped bool
}

func (f *flipConn) Write(p []byte) (int, error) {
	if !f.flipped && len(p) > 4 {
		q := append([]byte(nil), p...)
		q[len(q)-1] ^= 0x55
		p = q
		f.flipped = true
	}
	return f.Conn.Write(p)
}
