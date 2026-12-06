// Sky Walker VPN - stealth transport bridge.
//
// Terminates WebSocket-over-TLS connections from the app and forwards the
// WireGuard datagrams inside them to the local wg0 UDP port, so on the wire a
// tunnel looks like an ordinary HTTPS/WebSocket session instead of WireGuard.
//
//	phone: wireguard-go -> 127.0.0.1 relay -> [prelude] TLS(SNI) -> WebSocket
//	here:  TLS -> WebSocket -> one UDP socket per connection -> wg0 (127.0.0.1:51820)
//
// Each WebSocket binary message carries exactly one WireGuard datagram.
//
// Optional "prelude": a client may send a plain-text HTTP request on the raw TCP
// connection before its TLS ClientHello (useful where a network filters or
// zero-rates by Host header). The bridge answers it with a bare 200 and then
// starts TLS on the same connection. Connections that open with TLS directly
// are handled as usual, so both kinds share one port.
//
// Anything that is not a WebSocket upgrade on -path gets a plain decoy page,
// so a prober sees a boring web server.
//
// Standard library only:  go build -o skywalker-bridge .
package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxMessage    = 1 << 16 // a WireGuard datagram is < 64 KiB
	maxPrelude    = 8 << 10
	handshakeTime = 10 * time.Second
	idleTimeout   = 2 * time.Minute // client pings every 20s
	writeTimeout  = 15 * time.Second

	opCont  = 0x0
	opText  = 0x1
	opBin   = 0x2
	opClose = 0x8
	opPing  = 0x9
	opPong  = 0xA
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", env("BRIDGE_LISTEN", ":443"), "TCP address to accept stealth connections on")
	cert := flag.String("cert", env("BRIDGE_CERT", "bridge/cert.pem"), "TLS certificate (PEM)")
	key := flag.String("key", env("BRIDGE_KEY", "bridge/key.pem"), "TLS private key (PEM)")
	wg := flag.String("wg", env("BRIDGE_WG", "127.0.0.1:51820"), "WireGuard UDP address to forward to")
	path := flag.String("path", env("BRIDGE_PATH", "/ws"), "WebSocket path")
	flag.Parse()

	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatalf("load cert: %v", err)
	}
	wgAddr, err := net.ResolveUDPAddr("udp", *wg)
	if err != nil {
		log.Fatalf("wg address: %v", err)
	}
	tcp, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"}, // never h2: we hijack the connection
	}
	b := &bridge{wg: wgAddr, path: *path}
	srv := &http.Server{
		Handler:           b,
		ReadHeaderTimeout: handshakeTime,
		IdleTimeout:       idleTimeout,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:          log.New(io.Discard, "", 0), // probes and scanners are noise
	}
	log.Printf("skywalker-bridge on %s path=%s -> wg %s", tcp.Addr(), *path, wgAddr)
	log.Fatal(srv.Serve(newStealthListener(tcp, tlsConf)))
}

// ---- listener: optional plaintext prelude, then TLS ----------------------------

type stealthListener struct {
	inner net.Listener
	conf  *tls.Config
	ready chan net.Conn
	errc  chan error
}

func newStealthListener(inner net.Listener, conf *tls.Config) net.Listener {
	l := &stealthListener{inner: inner, conf: conf, ready: make(chan net.Conn), errc: make(chan error, 1)}
	go l.acceptLoop()
	return l
}

func (l *stealthListener) acceptLoop() {
	for {
		c, err := l.inner.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			l.errc <- err
			return
		}
		go l.prepare(c)
	}
}

// prepare consumes an optional prelude and completes the TLS handshake off the
// accept loop, so a slow client cannot stall everyone else.
func (l *stealthListener) prepare(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(handshakeTime))
	br := bufio.NewReaderSize(c, 4096)
	first, err := br.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	if first[0] != 0x16 { // not a TLS handshake record: expect an HTTP prelude
		if err := skipPrelude(br); err != nil {
			c.Close()
			return
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
			c.Close()
			return
		}
	}
	tc := tls.Server(&bufConn{Conn: c, r: br}, l.conf)
	if err := tc.Handshake(); err != nil {
		tc.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	l.ready <- tc
}

// skipPrelude reads one HTTP request head (up to the blank line). A body is not
// expected; the client starts TLS right after reading our reply.
func skipPrelude(br *bufio.Reader) error {
	total := 0
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return err
		}
		total += len(line)
		if total > maxPrelude {
			return errors.New("prelude too large")
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			if total <= 2 {
				continue // tolerate stray CRLFs before the request line
			}
			return nil
		}
	}
}

func (l *stealthListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case err := <-l.errc:
		return nil, err
	}
}
func (l *stealthListener) Close() error   { return l.inner.Close() }
func (l *stealthListener) Addr() net.Addr { return l.inner.Addr() }

// bufConn reads through the bufio.Reader that peeked at the prelude.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ---- HTTP: decoy page or WebSocket upgrade --------------------------------------

type bridge struct {
	wg     *net.UDPAddr
	path   string
	active atomic.Int64
}

func headerHas(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func decoy(w http.ResponseWriter) {
	const page = "<!doctype html><html><head><title>Welcome</title></head><body><p>It works.</p></body></html>\n"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", fmt.Sprint(len(page)))
	_, _ = io.WriteString(w, page)
}

func (b *bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if r.Method != http.MethodGet || r.URL.Path != b.path || key == "" ||
		!headerHas(r.Header, "Upgrade", "websocket") || !headerHas(r.Header, "Connection", "upgrade") {
		decoy(w)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		decoy(w)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	sum := sha1.Sum([]byte(key + wsGUID))
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := io.WriteString(conn, resp); err != nil {
		return
	}

	n := b.active.Add(1)
	log.Printf("open  %s (active %d)", conn.RemoteAddr(), n)
	err = b.pump(conn, rw.Reader)
	n = b.active.Add(-1)
	log.Printf("close %s (active %d): %v", conn.RemoteAddr(), n, err)
}

// pump moves datagrams both ways until either side fails. Each WebSocket
// connection gets its own UDP socket, so wg0 sees each phone as a distinct
// endpoint (127.0.0.1:<port>) and roams it when the phone reconnects.
func (b *bridge) pump(conn net.Conn, r *bufio.Reader) error {
	udp, err := net.DialUDP("udp", nil, b.wg)
	if err != nil {
		return err
	}
	defer udp.Close()

	ws := &wsWriter{conn: conn}
	go func() { // wg0 -> phone
		buf := make([]byte, maxMessage)
		for {
			n, err := udp.Read(buf)
			if err != nil {
				conn.Close()
				return
			}
			if err := ws.write(opBin, buf[:n]); err != nil {
				udp.Close()
				return
			}
		}
	}()

	var msg []byte // reassembly of fragmented messages (our client never fragments)
	for {         // phone -> wg0
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		fin, op, payload, err := readFrame(r)
		if err != nil {
			return err
		}
		switch op {
		case opPing:
			if err := ws.write(opPong, payload); err != nil {
				return err
			}
		case opPong:
		case opClose:
			_ = ws.write(opClose, nil)
			return io.EOF
		case opBin, opText, opCont:
			if op != opCont {
				msg = msg[:0]
			}
			if len(msg)+len(payload) > maxMessage {
				return errors.New("message too large")
			}
			msg = append(msg, payload...)
			if fin && len(msg) > 0 {
				if _, err := udp.Write(msg); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unknown opcode %d", op)
		}
	}
}

// ---- WebSocket framing (RFC 6455, server side) ----------------------------------

// readFrame reads one frame. Client frames must be masked.
func readFrame(r *bufio.Reader) (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	fin = h[0]&0x80 != 0
	op = h[0] & 0x0F
	if h[1]&0x80 == 0 {
		err = errors.New("unmasked client frame")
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
	if n > maxMessage {
		err = errors.New("frame too large")
		return
	}
	var mask [4]byte
	if _, err = io.ReadFull(r, mask[:]); err != nil {
		return
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return
	}
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	return
}

// wsWriter serialises writes from the UDP goroutine and the reader (pongs).
// Server frames are unmasked.
type wsWriter struct {
	mu   sync.Mutex
	conn net.Conn
	buf  []byte
}

func (w *wsWriter) write(op byte, p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	b := append(w.buf[:0], 0x80|op)
	switch n := len(p); {
	case n < 126:
		b = append(b, byte(n))
	case n <= 0xFFFF:
		b = append(b, 126, byte(n>>8), byte(n))
	default:
		b = append(b, 127)
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	b = append(b, p...) // one write -> one TLS record
	w.buf = b
	_ = w.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := w.conn.Write(b)
	return err
}
