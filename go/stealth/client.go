// Package stealth is the app side of the Sky Walker stealth transport: it
// carries WireGuard datagrams inside a WebSocket over TLS to the bridge
// (package bridgesrv), so on the wire the tunnel looks like HTTPS.
package stealth

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"skywalker/wsproto"
)

// Transport is how to reach the bridge, as the backend hands it out.
type Transport struct {
	URL     string // wss://host[:port]/path
	SNI     string // TLS server name to present; "" = the URL host. Not checked against the cert.
	CAPEM   string // the bridge certificate: the only one trusted (pinning)
	Prelude string // optional plain HTTP request sent before TLS; "" = none
}

type target struct {
	host, port, path, serverName string
	roots                        *x509.CertPool
}

func (t Transport) parse() (*target, error) {
	u, err := url.Parse(t.URL)
	if err != nil {
		return nil, fmt.Errorf("transport url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "wss") {
		return nil, errors.New("transport url must be wss://")
	}
	if u.Hostname() == "" {
		return nil, errors.New("transport url has no host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	roots := x509.NewCertPool()
	rest := []byte(t.CAPEM)
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("transport certificate: %w", err)
		}
		roots.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, errors.New("transport has no certificate")
	}
	name := t.SNI
	if name == "" {
		name = u.Hostname()
	}
	return &target{host: u.Hostname(), port: port, path: path, serverName: name, roots: roots}, nil
}

// BindFunc is called with each outgoing socket before it connects, e.g. to bind
// it to the Wi-Fi or mobile network on Android. nil = leave it alone.
type BindFunc func(fd uintptr) error

// Conn is one WebSocket link to the bridge.
type Conn struct {
	raw net.Conn
	tls *tls.Conn
	br  *bufio.Reader
	w   *wsproto.Writer

	readTimeout time.Duration
}

// Dial connects to the bridge: TCP to one of addrs (IP literals, tried in
// order) -> optional prelude -> TLS pinned to the transport cert with the SNI
// name -> WebSocket upgrade. readTimeout applies to every later read.
func Dial(t Transport, addrs []string, bind BindFunc, readTimeout time.Duration) (*Conn, error) {
	tg, err := t.parse()
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		addrs = []string{tg.host}
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	if bind != nil {
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			var berr error
			if err := rc.Control(func(fd uintptr) { berr = bind(fd) }); err != nil {
				return err
			}
			return berr
		}
	}
	var raw net.Conn
	var lastErr error
	for _, a := range addrs {
		raw, lastErr = d.Dial("tcp", net.JoinHostPort(a, tg.port))
		if lastErr == nil {
			break
		}
	}
	if raw == nil {
		return nil, lastErr
	}
	c, err := handshake(raw, t, tg, readTimeout)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

func handshake(raw net.Conn, t Transport, tg *target, readTimeout time.Duration) (*Conn, error) {
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second)) // handshake budget

	if t.Prelude != "" {
		if _, err := io.WriteString(raw, t.Prelude); err != nil {
			return nil, err
		}
		// Byte by byte: must not swallow anything that belongs to TLS.
		status, err := readHeadUnbuffered(raw)
		if err != nil {
			return nil, fmt.Errorf("prelude: %w", err)
		}
		f := strings.Fields(status)
		code := 0
		if len(f) >= 2 {
			code, _ = strconv.Atoi(f[1])
		}
		if !strings.HasPrefix(status, "HTTP/") || code < 100 || code > 299 {
			return nil, fmt.Errorf("prelude refused: %s", status)
		}
	}

	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// Pinning: the chain must lead to the transport cert. The name is not
		// checked, so the SNI can be any name (e.g. an allowed site).
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("bridge sent no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			inter := x509.NewCertPool()
			for _, rc := range rawCerts[1:] {
				if c, err := x509.ParseCertificate(rc); err == nil {
					inter.AddCert(c)
				}
			}
			_, err = leaf.Verify(x509.VerifyOptions{Roots: tg.roots, Intermediates: inter,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
			if err != nil {
				return fmt.Errorf("bridge certificate is not the pinned one: %w", err)
			}
			return nil
		},
	}
	if net.ParseIP(tg.serverName) == nil {
		conf.ServerName = tg.serverName // an IP literal means: send no SNI
	}
	tc := tls.Client(raw, conf)
	if err := tc.Handshake(); err != nil {
		return nil, err
	}

	key := wsproto.NewKey()
	req := "GET " + tg.path + " HTTP/1.1\r\n" +
		"Host: " + hostHeader(tg) + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"User-Agent: Mozilla/5.0\r\n\r\n"
	if _, err := io.WriteString(tc, req); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(tc, 32<<10)
	status, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	accept := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Sec-WebSocket-Accept") {
			accept = strings.TrimSpace(v)
		}
	}
	if f := strings.Fields(status); len(f) < 2 || f[1] != "101" {
		return nil, fmt.Errorf("upgrade refused: %s", strings.TrimSpace(status))
	}
	if accept != wsproto.AcceptKey(key) {
		return nil, errors.New("bad Sec-WebSocket-Accept")
	}
	_ = raw.SetDeadline(time.Time{})
	c := &Conn{raw: raw, tls: tc, br: br, w: &wsproto.Writer{Conn: tc, Mask: true, Timeout: 15 * time.Second}}
	c.readTimeout = readTimeout
	return c, nil
}

func hostHeader(tg *target) string {
	h := tg.serverName
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if tg.port != "443" {
		h += ":" + tg.port
	}
	return h
}

func readHeadUnbuffered(r io.Reader) (string, error) {
	var buf []byte
	var b [1]byte
	for len(buf) < 8<<10 {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		buf = append(buf, b[0])
		if strings.HasSuffix(string(buf), "\r\n\r\n") {
			s := string(buf)
			first, _, _ := strings.Cut(s, "\r\n")
			return first, nil
		}
	}
	return "", errors.New("response head too large")
}

// Send writes one datagram as one binary message.
func (c *Conn) Send(p []byte) error { return c.w.Write(wsproto.OpBin, p) }

// Ping sends a keepalive; the bridge answers with a pong.
func (c *Conn) Ping() error { return c.w.Write(wsproto.OpPing, nil) }

// Receive returns the next datagram, answering pings on the way.
func (c *Conn) Receive() ([]byte, error) {
	var msg []byte
	for {
		if c.readTimeout > 0 {
			_ = c.raw.SetReadDeadline(time.Now().Add(c.readTimeout))
		}
		fin, op, payload, err := wsproto.ReadFrame(c.br, false)
		if err != nil {
			return nil, err
		}
		switch op {
		case wsproto.OpPing:
			if err := c.w.Write(wsproto.OpPong, payload); err != nil {
				return nil, err
			}
		case wsproto.OpPong:
		case wsproto.OpClose:
			return nil, io.EOF
		case wsproto.OpBin, wsproto.OpText, wsproto.OpCont:
			if op != wsproto.OpCont {
				msg = msg[:0]
			}
			if len(msg)+len(payload) > wsproto.MaxMessage {
				return nil, errors.New("message too large")
			}
			msg = append(msg, payload...)
			if fin && len(msg) > 0 {
				return msg, nil
			}
		default:
			return nil, fmt.Errorf("unknown opcode %d", op)
		}
	}
}

// Close ends the link.
func (c *Conn) Close() error { return c.raw.Close() }
