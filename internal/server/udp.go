package server

import (
	"bytes"
	"encoding/binary"
)

const (
	udpMagic           = "P2P1"
	udpVersion         = 1
	udpTypeRegister    = 1
	udpTypeRegisterAck = 2
	udpHeaderSize      = 24
)

// udpLoop receives authenticated NAT-registration packets from agents. The
// cookie is delivered over the authenticated TLS control connection. All
// other packet types and unknown cookies are ignored.
func (s *Server) udpLoop() {
	buf := make([]byte, 2048)
	for {
		n, from, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < udpHeaderSize || !bytes.Equal(buf[:4], []byte(udpMagic)) || buf[4] != udpVersion {
			continue
		}
		if buf[5] != udpTypeRegister {
			continue
		}
		var cookie [16]byte
		copy(cookie[:], buf[8:24])
		s.mu.Lock()
		as := s.cookies[cookie]
		if as != nil && !s.closed {
			cp := *from
			as.udpAddr = &cp
		}
		s.mu.Unlock()
		if as == nil {
			continue
		}
		// Echo the registration token. Clients use the matching ack to prove
		// that the server observed their current UDP source address after a
		// NAT port change; older clients send no payload and keep working.
		echoLen := n - udpHeaderSize
		if echoLen > 16 {
			echoLen = 16
		}
		ack := make([]byte, udpHeaderSize+echoLen)
		copy(ack[0:4], []byte(udpMagic))
		ack[4] = udpVersion
		ack[5] = udpTypeRegisterAck
		binary.BigEndian.PutUint16(ack[6:8], 0)
		copy(ack[8:24], cookie[:])
		copy(ack[24:], buf[udpHeaderSize:udpHeaderSize+echoLen])
		_, _ = s.udpConn.WriteToUDP(ack, from)
	}
}
