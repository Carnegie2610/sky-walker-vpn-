#!/usr/bin/env bash
# Generate a self-signed TLS cert for the backend (HTTPS on the LAN / a cloud box).
# Usage:  ./deploy/gen-cert.sh [host-or-ip]      (default: this machine's LAN IP)
# Writes backend/cert.pem + backend/key.pem, then restart the backend to pick them up.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST="${1:-$(hostname -I | awk '{print $1}')}"
echo "[gen-cert] subject/SAN = $HOST"
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -keyout backend/key.pem -out backend/cert.pem \
  -subj "/CN=$HOST" -addext "subjectAltName=IP:$HOST" 2>/dev/null \
  || openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
       -keyout backend/key.pem -out backend/cert.pem -subj "/CN=$HOST"
chmod 600 backend/key.pem
echo "[gen-cert] wrote backend/cert.pem and backend/key.pem"
echo "[gen-cert] NOTE: self-signed. A phone must trust/pin it, or use a real"
echo "           domain + Let's Encrypt once the server is on the internet."
