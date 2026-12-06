// Package wsproto is the small slice of WebSocket (RFC 6455) that the Sky Walker
// stealth transport needs, shared by the bridge (server) and the app (client):
// binary messages carrying one WireGuard datagram each, plus ping/pong/close.
package wsproto

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	GUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	MaxMessage = 1 << 16 // a WireGuard datagram is < 64 KiB

	OpCont  = 0x0
	OpText  = 0x1
	OpBin   = 0x2
	OpClose = 0x8
	OpPing  = 0x9
	OpPong  = 0xA
)

// AcceptKey is the Sec-WebSocket-Accept value for a Sec-WebSocket-Key.
func AcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + GUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// NewKey returns a random Sec-WebSocket-Key.
func NewKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString(b[:])
}

// ReadFrame reads one frame. Frames from clients are masked and frames from
// servers are not; wantMasked says which side we are reading from.
func ReadFrame(r *bufio.Reader, wantMasked bool) (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	op = h[0] & 0x0F
	masked := h[1]&0x80 != 0
	if masked != wantMasked {
		if wantMasked {
			err = errors.New("unmasked client frame")
		} else {
			err = errors.New("masked server frame")
		}
		return
	}
	n := uint64(h[1] & 0x7F)
	switch n {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	if n > MaxMessage {
		err = errors.New("frame too large")
		return
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(r, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return
}

// Writer serialises frame writes from several goroutines. Client writers
// (Mask true) mask every frame, as RFC 6455 requires.
type Writer struct {
	mu      sync.Mutex
	Conn    net.Conn
	Mask    bool
	Timeout time.Duration
	buf     []byte
}

// Write sends one unfragmented frame in a single Write call (one TLS record).
func (w *Writer) Write(op byte, p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	b := append(w.buf[:0], 0x80|op)
	var maskBit byte
	if w.Mask {
		maskBit = 0x80
	}
	switch n := len(p); {
	case n < 126:
		b = append(b, maskBit|byte(n))
	case n <= 0xFFFF:
		b = append(b, maskBit|126, byte(n>>8), byte(n))
	default:
		b = append(b, maskBit|127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if w.Mask {
		var key [4]byte
		_, _ = rand.Read(key[:])
		b = append(b, key[:]...)
		start := len(b)
		b = append(b, p...)
		for i := range b[start:] {
			b[start+i] ^= key[i&3]
		}
	} else {
		b = append(b, p...)
	}
	w.buf = b
	if w.Timeout > 0 {
		_ = w.Conn.SetWriteDeadline(time.Now().Add(w.Timeout))
	}
	_, err := w.Conn.Write(b)
	return err
}
