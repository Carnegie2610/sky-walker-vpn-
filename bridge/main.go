// Sky Walker VPN - stealth transport bridge.
//
// Terminates WebSocket-over-TLS connections from the app and forwards the
// WireGuard datagrams inside them to the local wg0 UDP port. The protocol and
// server logic live in ../go (packages bridgesrv and wsproto), shared with the
// app's Go client so both sides always speak the same thing.
//
// Standard library only:  go build -o skywalker-bridge .
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net"
	"os"

	"skywalker/bridgesrv"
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
	log.Printf("skywalker-bridge on %s path=%s -> wg %s", tcp.Addr(), *path, wgAddr)
	log.Fatal(bridgesrv.Serve(tcp, pair, wgAddr, *path, log.Printf))
}
