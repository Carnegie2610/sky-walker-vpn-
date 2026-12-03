#!/usr/bin/env bash
# Undo deploy/install.sh. Run with: sudo ./deploy/uninstall.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo $0"; exit 1; }

systemctl disable --now skywalker-backend wg-quick@wg0 || true
rm -f /etc/systemd/system/skywalker-backend.service /etc/sysctl.d/99-skywalker.conf
systemctl daemon-reload
echo "[uninstall] services removed (left /etc/wireguard/wg0.conf in place)."
