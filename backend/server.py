#!/usr/bin/env python3
"""
Sky Walker VPN - provisioning backend.

A tiny, dependency-free HTTP(S) service.

  POST /provision      -> mint a fresh WireGuard peer, return a ready client.conf
  GET  /peers          -> the ledger of issued peers
  DELETE /peers/<ip>   -> remove a peer from wg0 and the ledger
  GET  /health         -> liveness (no auth)

Peer add/remove needs root (it calls `wg set`), so run it via the systemd unit
(deploy/install.sh) or, for a local test:

    sudo ENDPOINT=192.168.1.137:51820 python3 backend/server.py

Access control
--------------
Every endpoint except /health requires a bearer token:

    Authorization: Bearer <token>

The token is taken from $API_TOKEN, else from backend/api_token.txt. If neither
exists, one is generated and written to backend/api_token.txt on first start
(printed once). Keep it secret; it is git-ignored.

TLS (optional)
--------------
If backend/cert.pem and backend/key.pem exist (see deploy/gen-cert.sh), the
server speaks HTTPS. Otherwise plain HTTP (fine on a trusted LAN; use TLS or a
reverse proxy before exposing it).
"""
import hmac
import json
import os
import secrets
import ssl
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
TOKEN_FILE  = HERE / "api_token.txt"
CERT_FILE   = HERE / "cert.pem"
KEY_FILE    = HERE / "key.pem"


def load_token() -> str:
    """Resolve the API token: env wins, else the token file, else generate one."""
    env = os.environ.get("API_TOKEN", "").strip()
    if env:
        return env
    if TOKEN_FILE.exists():
        tok = TOKEN_FILE.read_text().strip()
        if tok:
            return tok
    tok = secrets.token_urlsafe(32)
    TOKEN_FILE.write_text(tok + "\n")
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except OSError:
        pass
    print(f"[backend] generated API token -> {TOKEN_FILE}")
    return tok


API_TOKEN = ""  # set in main()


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


def remove_peer_live(pubkey: str) -> tuple[bool, str]:
    """Remove the peer from the running interface. Needs root. Returns (ok, message)."""
    try:
        subprocess.run(
            ["wg", "set", WG_IFACE, "peer", pubkey, "remove"],
            capture_output=True, text=True, check=True,
        )
        return True, "peer removed from " + WG_IFACE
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


def delete_peer(ip: str) -> dict:
    """Remove a ledger peer by IP from wg0 and the ledger. Idempotent-ish:
    a 404 is raised when the IP is not in the ledger."""
    ledger = load_ledger()
    match = next((p for p in ledger["peers"] if p["ip"] == ip), None)
    if match is None:
        raise KeyError(ip)
    ok, msg = remove_peer_live(match["public_key"])
    # Drop from the ledger regardless: if wg said "no such peer" it is already gone;
    # a real failure is reported but we still stop re-adding it on restart.
    ledger["peers"] = [p for p in ledger["peers"] if p["ip"] != ip]
    save_ledger(ledger)
    return {"ip": ip, "removed": True, "peer_message": msg, "wg_ok": ok}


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

    def _authed(self) -> bool:
        """Constant-time bearer-token check."""
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        presented = header[len(prefix):] if header.startswith(prefix) else ""
        return bool(presented) and hmac.compare_digest(presented, API_TOKEN)

    def _require_auth(self) -> bool:
        if self._authed():
            return True
        self._send(401, {"error": "unauthorized", "hint": "send 'Authorization: Bearer <token>'"})
        return False

    def do_GET(self):
        if self.path == "/health":  # open: liveness only
            self._send(200, {
                "ok": True, "iface": WG_IFACE, "endpoint": ENDPOINT,
                "server_pubkey": server_pubkey(),
            })
        elif self.path == "/peers":
            if not self._require_auth():
                return
            self._send(200, load_ledger())
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/provision":
            if not self._require_auth():
                return
            try:
                self._send(200, provision())
            except ProvisionError as e:
                self._send(503, {"error": "could not add peer", "detail": str(e),
                                 "hint": "is wg0 up? run server/up-local.sh"})
            except Exception as e:  # noqa: BLE001
                self._send(500, {"error": str(e)})
        else:
            self._send(404, {"error": "not found"})

    def do_DELETE(self):
        if self.path.startswith("/peers/"):
            if not self._require_auth():
                return
            ip = self.path[len("/peers/"):]
            try:
                self._send(200, delete_peer(ip))
            except KeyError:
                self._send(404, {"error": "no such peer", "ip": ip})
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


def make_server() -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), Handler)
    if CERT_FILE.exists() and KEY_FILE.exists():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        print(f"[backend] TLS enabled (cert={CERT_FILE.name})")
    else:
        print("[backend] TLS off (no cert.pem/key.pem) - plain HTTP")
    return srv


def main():
    global API_TOKEN
    if not SERVER_PUBKEY_FILE.exists():
        sys.exit(f"missing {SERVER_PUBKEY_FILE} - run the server key generation first")
    API_TOKEN = load_token()
    restore_peers()
    srv = make_server()
    scheme = "https" if (CERT_FILE.exists() and KEY_FILE.exists()) else "http"
    print(f"[backend] Sky Walker provisioning API on {scheme}://0.0.0.0:{LISTEN_PORT}  iface={WG_IFACE}  endpoint={ENDPOINT}")
    print(f"[backend] server pubkey = {server_pubkey()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[backend] bye")


if __name__ == "__main__":
    main()
