// Package skywalkergo is the gomobile surface of the app's Go engine. It stays
// tiny and uses only types gomobile can bind (string, int, error, interfaces);
// the real code lives in the shared ../../go module (package stealth), which the
// bridge uses too.
//
// Built into android/app/libs/skywalker-go.aar by build.sh. From Kotlin:
// com.skywalker.go.skywalkergo.Skywalkergo.startRelay(...)
package skywalkergo

import (
	"strings"

	"skywalker/stealth"
)

// SocketBinder binds a socket (by file descriptor) to the chosen Android network
// before it connects. Implemented in Kotlin with Network.bindSocket().
type SocketBinder interface {
	Bind(fd int) error
}

// StatusListener receives link status changes ("connecting", "connected",
// "reconnecting (…)", "stopped"). Called from Go threads.
type StatusListener interface {
	OnStatus(status string)
}

// Relay is a running stealth relay.
type Relay struct {
	r *stealth.Relay
}

// StartRelay starts the loopback relay to the bridge. addrs is a comma-separated
// list of the bridge's IP addresses (resolved before the tunnel is up). binder
// and listener may be null.
func StartRelay(url, sni, caPem, prelude, addrs string, binder SocketBinder, listener StatusListener) (*Relay, error) {
	var list []string
	for _, a := range strings.Split(addrs, ",") {
		if a = strings.TrimSpace(a); a != "" {
			list = append(list, a)
		}
	}
	var bind stealth.BindFunc
	if binder != nil {
		bind = func(fd uintptr) error { return binder.Bind(int(fd)) }
	}
	var status func(string)
	if listener != nil {
		status = listener.OnStatus
	}
	r, err := stealth.Start(stealth.Transport{URL: url, SNI: sni, CAPEM: caPem, Prelude: prelude}, list, bind, status)
	if err != nil {
		return nil, err
	}
	return &Relay{r: r}, nil
}

// LocalPort is where WireGuard's Endpoint must point (127.0.0.1:LocalPort).
func (r *Relay) LocalPort() int { return r.r.LocalPort() }

// Stop closes the relay; safe to call more than once.
func (r *Relay) Stop() { r.r.Stop() }
