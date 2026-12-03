#!/usr/bin/env python3
"""
Sky Walker VPN - provisioning backend (Milestone 3).

A tiny, dependency-free HTTP service. On POST /provision it:
  1. generates a fresh WireGuard key pair for the new device
  2. assigns the next free tunnel IP (10.8.0.3, .4, ...)
  3. adds the device as a live peer on the wg0 interface
  4. returns a ready-to-use client.conf (text + fields)

Run it next to the server/ folder. Peer-adding needs root (it calls `wg set`),
so for a local test start it with sudo:

    sudo ENDPOINT=192.168.1.137:51820 python3 backend/server.py

Endpoints:
    GET  /health      -> {"ok": true, ...}
    POST /provision   -> {"ip": "...", "config": "<conf text>", "peer_added": bool}
    GET  /peers       -> the ledger of issued peers
"""
import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from datetime import datetime, timezone

# ---- configuration (override via environment) --------------------------------
HERE        = Path(__file__).resolve().parent
PROJECT     = HERE.parent
WG_IFACE    = os.environ.get("WG_IFACE", "wg0")
ENDPOINT    = os.environ.get("ENDPOINT", "192.168.1.137:51820")
DNS         = os.environ.get("DNS", "1.1.1.1")
SUBNET_PREFIX = os.environ.get("SUBNET_PREFIX", "10.8.0")   # .1 = server
FIRST_HOST  = int(os.environ.get("FIRST_HOST", "3"))        # .2 is the legacy hardcoded client
LISTEN_PORT = int(os.environ.get("PORT", "8080"))
SERVER_PUBKEY_FILE = PROJECT / "server" / "server_public.key"
LEDGER      = HERE / "peers.json"


def server_pubkey() -> str:
    return SERVER_PUBKEY_FILE.read_text().strip()


def load_ledger() -> dict:
    if LEDGER.exists():
        return json.loads(LEDGER.read_text())
    return {"next_host": FIRST_HOST, "peers": []}


def save_ledger(data: dict) -> None:
    LEDGER.write_text(json.dumps(data, indent=2))


def gen_keypair() -> tuple[str, str]:
    priv = subprocess.run(["wg", "genkey"], capture_output=True, text=True, check=True).stdout.strip()
    pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True, text=True, check=True).stdout.strip()
    return priv, pub


def add_peer_live(pubkey: str, ip: str) -> tuple[bool, str]:
    """Add the peer to the running interface. Needs root. Returns (ok, message)."""
    try:
        subprocess.run(
            ["wg", "set", WG_IFACE, "peer", pubkey, "allowed-ips", f"{ip}/32"],
            capture_output=True, text=True, check=True,
        )
        return True, "peer added to " + WG_IFACE
    except FileNotFoundError:
        return False, "wg not found"
    except subprocess.CalledProcessError as e:
        return False, (e.stderr or "wg set failed").strip()


def build_config(priv: str, ip: str) -> str:
    return (
        "# Sky Walker VPN - issued by backend\n"
        "[Interface]\n"
        f"PrivateKey = {priv}\n"
        f"Address = {ip}/32\n"
        f"DNS = {DNS}\n\n"
        "[Peer]\n"
        f"PublicKey = {server_pubkey()}\n"
        f"Endpoint = {ENDPOINT}\n"
        "AllowedIPs = 0.0.0.0/0\n"
        "PersistentKeepalive = 25\n"
    )


class ProvisionError(Exception):
    """The peer could not be added to the live interface; nothing was committed."""


def provision() -> dict:
    ledger = load_ledger()
    host = ledger["next_host"]
    ip = f"{SUBNET_PREFIX}.{host}"
    priv, pub = gen_keypair()
    added, msg = add_peer_live(pub, ip)
    if not added:
        # Do not burn an IP or record a peer that isn't really on the interface.
        raise ProvisionError(msg)
    ledger["peers"].append({
        "ip": ip,
        "public_key": pub,
        "created": datetime.now(timezone.utc).isoformat(),
        "peer_added": True,
    })
    ledger["next_host"] = host + 1
    save_ledger(ledger)
    return {
        "ip": ip,
        "public_key": pub,
        "peer_added": True,
        "peer_message": msg,
        "config": build_config(priv, ip),
    }


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload: dict):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("[backend] " + (fmt % args) + "\n")

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {
                "ok": True, "iface": WG_IFACE, "endpoint": ENDPOINT,
                "server_pubkey": server_pubkey(),
            })
        elif self.path == "/peers":
            self._send(200, load_ledger())
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/provision":
            try:
                self._send(200, provision())
            except ProvisionError as e:
                self._send(503, {"error": "could not add peer", "detail": str(e),
                                 "hint": "is wg0 up? run server/up-local.sh"})
            except Exception as e:  # noqa: BLE001
                self._send(500, {"error": str(e)})
        else:
            self._send(404, {"error": "not found"})


def restore_peers() -> None:
    """Re-add every ledger peer to wg0. Peers added with `wg set` live only in the
    running interface, so they vanish when wg0 restarts (e.g. on reboot)."""
    peers = load_ledger()["peers"]
    if not peers:
        return
    ok = 0
    for p in peers:
        added, msg = add_peer_live(p["public_key"], p["ip"])
        if added:
            ok += 1
        else:
            print(f"[backend] could not restore {p['ip']}: {msg}")
    print(f"[backend] restored {ok}/{len(peers)} peers to {WG_IFACE}")


def main():
    if not SERVER_PUBKEY_FILE.exists():
        sys.exit(f"missing {SERVER_PUBKEY_FILE} - run the server key generation first")
    restore_peers()
    srv = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    print(f"[backend] Sky Walker provisioning API on :{LISTEN_PORT}  iface={WG_IFACE}  endpoint={ENDPOINT}")
    print(f"[backend] server pubkey = {server_pubkey()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[backend] bye")


if __name__ == "__main__":
    main()
