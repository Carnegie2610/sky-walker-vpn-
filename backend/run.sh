#!/usr/bin/env bash
# Start the Sky Walker provisioning backend with privileges to add peers live.
# Override ENDPOINT if your server IP changes.
cd "$(dirname "$0")/.."
sudo ENDPOINT="${ENDPOINT:-192.168.1.137:51820}" python3 backend/server.py
