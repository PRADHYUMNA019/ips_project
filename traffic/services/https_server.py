#!/usr/bin/env python3
"""
traffic/services/https_server.py — HTTPS server for IoT camera uploads & exfiltration target.

Runs in netns 'srv' on port 443 (or custom port) with TLS 1.2/1.3.
"""

import argparse
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Optional, Sequence

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)
CERTS_DIR = os.path.join(REPO_DIR, "traffic", "certs")
CERT_FILE = os.path.join(CERTS_DIR, "server.crt")
KEY_FILE = os.path.join(CERTS_DIR, "server.key")


class EdgeHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        payload = b"Edge HTTPS Gateway OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        # Read payload
        body = self.rfile.read(content_length) if content_length > 0 else b""
        resp = b'{"status": "received", "bytes": ' + str(len(body)).encode() + b"}\n"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, format, *args):
        # Quiet logging
        pass


def parse_port(argv: Optional[Sequence[str]] = None) -> int:
    """Parse HTTPS listen port from positional `port` or `--port <N>` (default 443)."""
    parser = argparse.ArgumentParser(description="Edge HTTPS Gateway server")
    parser.add_argument("positional_port", nargs="?", type=int, default=None, help="Positional port (legacy CLI)")
    parser.add_argument("--port", "-p", type=int, default=None, help="HTTPS port to bind (default: 443)")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.port is not None:
        return int(args.port)
    if args.positional_port is not None:
        return int(args.positional_port)
    return 443


def run_https_server(host="0.0.0.0", port=443):
    if not os.path.exists(CERT_FILE) or not os.path.exists(KEY_FILE):
        # Auto generate certs if needed
        from traffic.tls_server import ensure_certs

        ensure_certs()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    server = HTTPServer((host, port), EdgeHTTPHandler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    print(f"[HTTPS] Serving on https://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run_https_server(port=parse_port())
