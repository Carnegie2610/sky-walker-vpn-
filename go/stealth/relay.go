package stealth

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pingEvery   = 20 * time.Second
	readTimeout = 50 * time.Second // > 2 pings without an answer = dead link
)

// Relay sits between the stock WireGuard backend and the bridge:
//
//	wireguard-go --UDP--> 127.0.0.1:LocalPort() --WebSocket/TLS--> bridge --UDP--> wg0
//
// The WireGuard config is rewritten so its Endpoint is the relay (done by the
// app). Datagrams are dropped while the link is down; WireGuard retransmits.
// The relay reconnects by itself with backoff (network switch, server restart).
type Relay struct {
	t      Transport
	addrs  []string
	bind   BindFunc
	status func(string)

	udp    *net.UDPConn
	wgPeer atomic.Pointer[net.UDPAddr]
	conn   atomic.Pointer[Conn]

	stopOnce sync.Once
	done     chan struct{}
}

// Start validates t, opens the loopback socket and begins connecting.
// addrs are the bridge's IP addresses, resolved by the caller before the tunnel
// is up (afterwards DNS may need the tunnel); empty = resolve the URL host here.
// status (may be nil) receives "connecting", "connected", "reconnecting (…)" and
// "stopped"; it is called from relay goroutines.
func Start(t Transport, addrs []string, bind BindFunc, status func(string)) (*Relay, error) {
	if _, err := t.parse(); err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	if status == nil {
		status = func(string) {}
	}
	r := &Relay{t: t, addrs: addrs, bind: bind, status: status, udp: udp, done: make(chan struct{})}
	go r.fromWireGuard()
	go r.linkLoop()
	go r.pinger()
	return r, nil
}

// LocalPort is where WireGuard's Endpoint must point (127.0.0.1:LocalPort).
func (r *Relay) LocalPort() int { return r.udp.LocalAddr().(*net.UDPAddr).Port }

// Stop closes everything; safe to call more than once.
func (r *Relay) Stop() {
	r.stopOnce.Do(func() {
		close(r.done)
		r.udp.Close()
		if c := r.conn.Load(); c != nil {
			c.Close()
		}
		r.status("stopped")
	})
}

func (r *Relay) stopped() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// fromWireGuard: WireGuard -> bridge.
func (r *Relay) fromWireGuard() {
	buf := make([]byte, 65535)
	for {
		n, from, err := r.udp.ReadFromUDP(buf)
		if err != nil {
			if r.stopped() {
				return
			}
			continue
		}
		r.wgPeer.Store(from)
		c := r.conn.Load()
		if c == nil {
			continue
		}
		if err := c.Send(buf[:n]); err != nil {
			c.Close() // the link loop notices and reconnects
		}
	}
}

// linkLoop owns the connection: connect, pump bridge -> WireGuard, back off, repeat.
func (r *Relay) linkLoop() {
	backoff := time.Second
	for !r.stopped() {
		started := time.Now()
		r.status("connecting")
		err := r.session()
		if r.stopped() {
			return
		}
		r.status(fmt.Sprintf("reconnecting (%v)", short(err)))
		if time.Since(started) > 30*time.Second {
			backoff = time.Second
		}
		select {
		case <-r.done:
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 15*time.Second {
			backoff = 15 * time.Second
		}
	}
}

func (r *Relay) session() error {
	c, err := Dial(r.t, r.addrs, r.bind, readTimeout)
	if err != nil {
		return err
	}
	defer c.Close()
	r.conn.Store(c)
	defer r.conn.CompareAndSwap(c, nil)
	if r.stopped() {
		return errors.New("stopped")
	}
	r.status("connected")
	for {
		msg, err := c.Receive()
		if err != nil {
			return err
		}
		if to := r.wgPeer.Load(); to != nil {
			_, _ = r.udp.WriteToUDP(msg, to)
		}
	}
}

// pinger keeps middleboxes from idling us out and lets the read timeout catch dead links.
func (r *Relay) pinger() {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-t.C:
			if c := r.conn.Load(); c != nil {
				if err := c.Ping(); err != nil {
					c.Close()
				}
			}
		}
	}
}

func short(err error) string {
	if err == nil {
		return "closed"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	s := err.Error()
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}
