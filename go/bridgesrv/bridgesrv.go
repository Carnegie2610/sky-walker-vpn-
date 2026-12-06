// Package bridgesrv is the server side of the Sky Walker stealth transport.
//
// It terminates WebSocket-over-TLS connections from the app and forwards the
// WireGuard datagrams inside them to the WireGuard UDP port, so on the wire a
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
// Anything that is not a WebSocket upgrade on the path gets a plain decoy page,
// so a prober sees a boring web server.
package bridgesrv

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"skywalker/wsproto"
)

const (
	maxPrelude    = 8 << 10
	handshakeTime = 10 * time.Second
	idleTimeout   = 2 * time.Minute // client pings every 20s
	writeTimeout  = 15 * time.Second
)

// Serve accepts stealth connections on ln until it fails. cert is the bridge's
// TLS certificate, wg the WireGuard UDP address, path the WebSocket path.
// logf may be nil.
func Serve(ln net.Listener, cert tls.Certificate, wg *net.UDPAddr, path string, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"}, // never h2: we hijack the connection
	}
	srv := &http.Server{
		Handler:           &bridge{wg: wg, path: path, logf: logf},
		ReadHeaderTimeout: handshakeTime,
		IdleTimeout:       idleTimeout,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ErrorLog:          log.New(io.Discard, "", 0), // probes and scanners are noise
	}
	return srv.Serve(newStealthListener(ln, tlsConf))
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
	logf   func(string, ...any)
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

	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsproto.AcceptKey(key) + "\r\n\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := io.WriteString(conn, resp); err != nil {
		return
	}

	n := b.active.Add(1)
	b.logf("open  %s (active %d)", conn.RemoteAddr(), n)
	err = b.pump(conn, rw.Reader)
	n = b.active.Add(-1)
	b.logf("close %s (active %d): %v", conn.RemoteAddr(), n, err)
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

	ws := &wsproto.Writer{Conn: conn, Timeout: writeTimeout}
	go func() { // wg0 -> phone
		buf := make([]byte, wsproto.MaxMessage)
		for {
			n, err := udp.Read(buf)
			if err != nil {
				conn.Close()
				return
			}
			if err := ws.Write(wsproto.OpBin, buf[:n]); err != nil {
				udp.Close()
				return
			}
		}
	}()

	var msg []byte // reassembly of fragmented messages (our client never fragments)
	for {          // phone -> wg0
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		fin, op, payload, err := wsproto.ReadFrame(r, true)
		if err != nil {
			return err
		}
		switch op {
		case wsproto.OpPing:
			if err := ws.Write(wsproto.OpPong, payload); err != nil {
				return err
			}
		case wsproto.OpPong:
		case wsproto.OpClose:
			_ = ws.Write(wsproto.OpClose, nil)
			return io.EOF
		case wsproto.OpBin, wsproto.OpText, wsproto.OpCont:
			if op != wsproto.OpCont {
				msg = msg[:0]
			}
			if len(msg)+len(payload) > wsproto.MaxMessage {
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
