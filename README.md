# Sky Walker VPN

A self-hosted WireGuard VPN: an Android client, a provisioning backend, and a
one-command server deploy.

## Layout
- `android/`  — Android app (Kotlin). Each phone auto-provisions its own profile
  on first launch; can also import a `.conf`. Optional LAN proxy sharing.
- `backend/`  — dependency-free Python service. `POST /provision` mints a new
  WireGuard peer and returns a ready `client.conf`.
- `server/`   — WireGuard server config and local up/down scripts.
- `bridge/`   — stealth bridge (Go, stdlib only): WireGuard over WebSocket/TLS.
- `deploy/`   — systemd units + `install.sh` to start wg0 + backend + bridge on boot.

## Secrets (never committed)
Real keys and configs are git-ignored. Start from the templates:
- `server/wg0.conf.example`     → `server/wg0.conf`
- `server/client.conf.example`  → `server/client.conf`
- `android/local.properties.example` → `android/local.properties`

Generate keys with `wg genkey` / `wg pubkey`.

## Build the app
System Java is often too old for Android Gradle; use Android Studio's JDK:

    cd android
    JAVA_HOME=/opt/android-studio/jbr ./gradlew assembleDebug

## Run the server
    sudo ./deploy/install.sh     # one-time: wg0 + backend start on boot

## Stealth mode (WireGuard over WebSocket/TLS)
Against DPI that blocks WireGuard's UDP fingerprint, the app can carry the tunnel
inside an ordinary-looking HTTPS WebSocket:

    phone: wireguard-go -> 127.0.0.1 relay -> [HTTP prelude] TLS(SNI) -> WebSocket
    server: skywalker-bridge (:443) -> UDP -> wg0 (127.0.0.1:51820)

- The app keeps the stock WireGuard backend. `StealthRelay` points the Endpoint
  at a loopback relay and routes the bridge's IP outside the tunnel.
- The bridge's self-signed certificate is pinned (handed out by `/provision`),
  so the SNI can be any name you like.
- Optional prelude: a plain-text HTTP request sent before TLS, for networks
  that filter or zero-rate by Host header.
- Anything that isn't a WebSocket upgrade on the right path gets a decoy page.

Setup (server):

    cd bridge && go build -o skywalker-bridge .        # needs Go, server only
    sudo ./deploy/install.sh                           # cert, unit, backend settings
    # optional: sudo WS_SNI=www.example.com WS_PRELUDE='GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]' ./deploy/install.sh

Phones pick it up on their next **New profile**. The **Stealth** switch in the app
falls back to plain UDP. Profiles imported from a `.conf` always use plain UDP.
Trade-off: TCP carries the tunnel, so throughput on lossy links is lower than
plain WireGuard.

Tests (JVM; the last one runs against a live bridge with a UDP echo as `-wg`):

    BRIDGE_TEST_URL=wss://127.0.0.1:18443/ws BRIDGE_TEST_CA=bridge/cert.pem \
      JAVA_HOME=/opt/android-studio/jbr ./gradlew testDebugUnitTest

## Status
Milestones 1–4 complete (basic tunnel, config import, provisioning backend,
LAN sharing), plus stealth transport (WebSocket/TLS + SNI + prelude). See `architecture.html`.
