package stealth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"skywalker/bridgesrv"
)

// selfSigned returns a cert for "bridge.test" (deliberately not the SNI we send).
func selfSigned(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "bridge.test"},
		DNSNames:     []string{"bridge.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// startBridge runs the real bridge in-process in front of a UDP echo server
// standing in for wg0. Returns the wss URL and the bridge's cert PEM.
func startBridge(t *testing.T) (string, string) {
	t.Helper()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, pemText := selfSigned(t)
	go func() { _ = bridgesrv.Serve(ln, cert, echo.LocalAddr().(*net.UDPAddr), "/ws", t.Logf) }()
	t.Cleanup(func() { ln.Close(); echo.Close() })
	return "wss://" + ln.Addr().String() + "/ws", pemText
}

func roundTrip(t *testing.T, r *Relay) {
	t.Helper()
	wg, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.LocalPort()})
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()
	back := make([]byte, 65535)
	for _, size := range []int{1, 148, 1420, 9000} {
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i*31 + size)
		}
		ok := false
		// The relay drops packets until it is connected; retry like WireGuard would.
		for attempt := 0; attempt < 40 && !ok; attempt++ {
			_, _ = wg.Write(payload)
			_ = wg.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			n, err := wg.Read(back)
			ok = err == nil && bytes.Equal(back[:n], payload)
		}
		if !ok {
			t.Fatalf("no echo for size %d", size)
		}
	}
}

type statusLog struct {
	mu  sync.Mutex
	all []string
}

func (s *statusLog) add(v string) { s.mu.Lock(); s.all = append(s.all, v); s.mu.Unlock() }
func (s *statusLog) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.all) == 0 {
		return ""
	}
	return s.all[len(s.all)-1]
}

func TestRelayThroughBridge(t *testing.T) {
	url, pemText := startBridge(t)
	variants := []Transport{
		{URL: url, CAPEM: pemText},                         // SNI = URL host (an IP: no SNI sent)
		{URL: url, SNI: "www.example.com", CAPEM: pemText}, // any SNI: cert is pinned, not name-checked
		{URL: url, SNI: "www.example.com", CAPEM: pemText,
			Prelude: "GET / HTTP/1.1\r\nHost: zero.example.net\r\n\r\n"},
	}
	for _, tr := range variants {
		var st statusLog
		bound := 0
		var mu sync.Mutex
		r, err := Start(tr, nil, func(fd uintptr) error { mu.Lock(); bound++; mu.Unlock(); return nil }, st.add)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, r)
		if got := st.last(); got != "connected" {
			t.Errorf("status = %q", got)
		}
		mu.Lock()
		if bound == 0 {
			t.Error("bind callback never called")
		}
		mu.Unlock()
		r.Stop()
		r.Stop() // idempotent
		if got := st.last(); got != "stopped" {
			t.Errorf("status after stop = %q", got)
		}
	}
}

func TestBindErrorAbortsDial(t *testing.T) {
	url, pemText := startBridge(t)
	_, err := Dial(Transport{URL: url, CAPEM: pemText}, nil,
		func(uintptr) error { return syscall.EPERM }, time.Second)
	if err == nil {
		t.Fatal("dial succeeded although binding the socket failed")
	}
}

func TestWrongPinRefused(t *testing.T) {
	url, _ := startBridge(t)
	_, otherPEM := selfSigned(t)
	_, err := Dial(Transport{URL: url, CAPEM: otherPEM}, nil, nil, time.Second)
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("want pin error, got %v", err)
	}
}

func TestBadTransportRejected(t *testing.T) {
	for _, tr := range []Transport{
		{URL: "https://x/ws", CAPEM: "x"},
		{URL: "wss:///ws", CAPEM: "x"},
		{URL: "wss://x/ws", CAPEM: "no cert here"},
	} {
		if _, err := Start(tr, nil, nil, nil); err == nil {
			t.Errorf("accepted %+v", tr)
		}
	}
}

func TestDecoyForPlainVisitors(t *testing.T) {
	url, _ := startBridge(t)
	addr := strings.TrimSuffix(strings.TrimPrefix(url, "wss://"), "/ws")
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	body, _ := io.ReadAll(c)
	if !strings.Contains(string(body), "It works.") {
		t.Fatalf("no decoy page: %q", body)
	}
}
