#!/usr/bin/env bash
# Generate a self-signed TLS cert for the backend (HTTPS on the LAN / a cloud box)
# or, with OUT=bridge, for the stealth bridge.
# Usage:  ./deploy/gen-cert.sh [host-or-ip]      (default: this machine's LAN IP)
#         OUT=bridge ./deploy/gen-cert.sh        (bridge/cert.pem + bridge/key.pem)
# Writes $OUT/cert.pem + $OUT/key.pem (OUT defaults to backend), then restart the
# service to pick them up.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST="${1:-$(hostname -I | awk '{print $1}')}"
OUT="${OUT:-backend}"
mkdir -p "$OUT"
echo "[gen-cert] subject/SAN = $HOST"
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout "$OUT/key.pem" -out "$OUT/cert.pem" \
  -subj "/CN=$HOST" -addext "subjectAltName=IP:$HOST" 2>/dev/null \
  || openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
       -keyout "$OUT/key.pem" -out "$OUT/cert.pem" -subj "/CN=$HOST"
chmod 600 "$OUT/key.pem"
echo "[gen-cert] wrote $OUT/cert.pem and $OUT/key.pem"
echo "[gen-cert] NOTE: self-signed. A phone must trust/pin it, or use a real"
echo "           domain + Let's Encrypt once the server is on the internet."
