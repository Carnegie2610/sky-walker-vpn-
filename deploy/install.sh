#!/usr/bin/env bash
# One-time setup: makes wg0 + the provisioning backend start automatically on boot.
# Run once with:  sudo ./deploy/install.sh
# Re-run any time you change server/wg0.conf or your LAN IP changes.
set -euo pipefail

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo $0"; exit 1; }

PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
LAN_IP="$(hostname -I | awk '{print $1}')"
ENDPOINT="${ENDPOINT:-$LAN_IP:51820}"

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

sleep 1
systemctl --no-pager --lines=0 status wg-quick@wg0 skywalker-backend || true
echo
curl -s localhost:8080/health && echo && echo "[install] done - both start automatically on boot now."
