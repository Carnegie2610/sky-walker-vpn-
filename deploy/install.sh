#!/usr/bin/env bash
# One-time setup: makes wg0, the provisioning backend and the stealth bridge start
# automatically on boot.
# Run once with:  sudo ./deploy/install.sh
# Re-run any time you change server/wg0.conf, your LAN IP or the stealth settings.
#
# Stealth transport (WireGuard over WebSocket/TLS, see bridge/main.go) is on by
# default when the bridge is built (cd bridge && go build -o skywalker-bridge .).
# Tune it on the command line, e.g.:
#   sudo WS_SNI=www.example.com ./deploy/install.sh
#   sudo WS_PRELUDE='GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]' ./deploy/install.sh
#   sudo STEALTH=0 ./deploy/install.sh          # plain WireGuard only
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo $0"; exit 1; }

PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
LAN_IP="$(hostname -I | awk '{print $1}')"
ENDPOINT="${ENDPOINT:-$LAN_IP:51820}"
STEALTH="${STEALTH:-1}"
STEALTH_PORT="${STEALTH_PORT:-443}"
WS_PATH="${WS_PATH:-/ws}"
WS_URL="${WS_URL:-wss://$LAN_IP:$STEALTH_PORT$WS_PATH}"
WS_SNI="${WS_SNI:-}"
WS_PRELUDE="${WS_PRELUDE:-}"
OWNER="${SUDO_USER:-root}"

echo "[install] project  = $PROJECT"
echo "[install] endpoint = $ENDPOINT"

# 1. IP forwarding, persistent across reboots
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-skywalker.conf
sysctl -q --system

# 2. WireGuard server config (private key inside -> root-only)
install -m 600 -o root -g root "$PROJECT/server/wg0.conf" /etc/wireguard/wg0.conf

# 3. Backend service
sed -e "s|__PROJECT__|$PROJECT|g" -e "s|__ENDPOINT__|$ENDPOINT|g" \
    "$PROJECT/deploy/skywalker-backend.service" > /etc/systemd/system/skywalker-backend.service

# 3b. Stealth bridge (optional): build if needed, cert, unit, backend settings
mkdir -p /etc/skywalker
BRIDGE_BIN="$PROJECT/bridge/skywalker-bridge"
if [ "$STEALTH" = "1" ] && [ ! -x "$BRIDGE_BIN" ] && command -v go >/dev/null; then
    echo "[install] building bridge"
    (cd "$PROJECT/bridge" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o skywalker-bridge .)
    chown "$OWNER": "$BRIDGE_BIN"
fi
if [ "$STEALTH" = "1" ] && [ -x "$BRIDGE_BIN" ]; then
    if [ ! -f "$PROJECT/bridge/cert.pem" ] || [ ! -f "$PROJECT/bridge/key.pem" ]; then
        OUT=bridge "$PROJECT/deploy/gen-cert.sh" "$LAN_IP"
        chown "$OWNER": "$PROJECT/bridge/cert.pem" "$PROJECT/bridge/key.pem"
    fi
    install -m 755 "$BRIDGE_BIN" /usr/local/bin/skywalker-bridge
    sed -e "s|__PROJECT__|$PROJECT|g" -e "s|__LISTEN__|:$STEALTH_PORT|g" -e "s|__WSPATH__|$WS_PATH|g" \
        "$PROJECT/deploy/skywalker-bridge.service" > /etc/systemd/system/skywalker-bridge.service
    # EnvironmentFile: one KEY=value per line, value taken verbatim (no quotes needed).
    umask 077
    printf 'WS_URL=%s\nWS_SNI=%s\nWS_PRELUDE=%s\n' "$WS_URL" "$WS_SNI" "$WS_PRELUDE" > /etc/skywalker/stealth.env
    umask 022
    echo "[install] stealth  = $WS_URL sni=${WS_SNI:-(url host)} prelude=${WS_PRELUDE:+yes}"
    STEALTH_ON=1
else
    [ "$STEALTH" = "1" ] && echo "[install] stealth  = OFF (no bridge binary; install Go or build bridge/ first)"
    rm -f /etc/skywalker/stealth.env
    if [ -f /etc/systemd/system/skywalker-bridge.service ]; then
        systemctl disable --now skywalker-bridge || true
        rm -f /etc/systemd/system/skywalker-bridge.service
    fi
    STEALTH_ON=0
fi

# 4. Stop any manually started copies so the services can take over
pkill -f "$PROJECT/backend/server.py" 2>/dev/null || true
pkill -f "python3 backend/server.py" 2>/dev/null || true
if ip link show wg0 >/dev/null 2>&1 && ! systemctl is-active -q wg-quick@wg0; then
    wg-quick down wg0 || true
fi

# 5. Enable + (re)start
systemctl daemon-reload
systemctl enable wg-quick@wg0 skywalker-backend
systemctl restart wg-quick@wg0
systemctl restart skywalker-backend
UNITS="wg-quick@wg0 skywalker-backend"
if [ "$STEALTH_ON" = "1" ]; then
    systemctl enable skywalker-bridge
    systemctl restart skywalker-bridge
    UNITS="$UNITS skywalker-bridge"
fi

sleep 1
systemctl --no-pager --lines=0 status $UNITS || true
echo
curl -s localhost:8080/health && echo && echo "[install] done - $UNITS start automatically on boot now."
