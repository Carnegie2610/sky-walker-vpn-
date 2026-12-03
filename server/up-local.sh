#!/usr/bin/env bash
set -e
sudo sysctl -w net.ipv4.ip_forward=1
sudo cp wg0.conf /etc/wireguard/wg0.conf
sudo wg-quick up wg0
sudo wg show
echo "LAN IP (use as client Endpoint): $(hostname -I | awk '{print $1}')"
