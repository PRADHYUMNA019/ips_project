#!/usr/bin/env python3
"""
traffic/tls_server.py — TLS echo server (port 8883).
Run in the server namespace:
  sudo ip netns exec srv python3 traffic/tls_server.py
"""

import ssl
import socket
import threading
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
logger = logging.getLogger("TLS-Server")

import os
import subprocess

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.abspath(os.path.join(BASE_DIR, ".."))
CERTS_DIR = os.path.join(BASE_DIR, "certs")
CERT = os.path.join(CERTS_DIR, "server.crt")
KEY = os.path.join(CERTS_DIR, "server.key")


def load_configured_tls_port() -> int:
    """Read canonical TLS port from configs/system.yaml (fallback 8883)."""
    cfg_path = os.path.join(REPO_DIR, "configs", "system.yaml")
    if os.path.exists(cfg_path):
        try:
            import yaml

            with open(cfg_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            return int(data.get("system", {}).get("tls_port", 8883))
        except Exception:
            return 8883
    return 8883


HOST, PORT = "0.0.0.0", load_configured_tls_port()


def ensure_certs():
    if not os.path.exists(CERTS_DIR):
        os.makedirs(CERTS_DIR, exist_ok=True)
    if not os.path.exists(CERT) or not os.path.exists(KEY):
        logger.info(f"Generating self-signed certificate in {CERTS_DIR}...")
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
            import datetime
            import ipaddress

            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = issuer = x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, "10.0.2.10"),
                ]
            )
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
                .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
                .add_extension(
                    x509.SubjectAlternativeName(
                        [
                            x509.IPAddress(ipaddress.IPv4Address("10.0.2.10")),
                            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                            x509.DNSName("localhost"),
                        ]
                    ),
                    critical=False,
                )
                .sign(key, hashes.SHA256())
            )
            with open(KEY, "wb") as f:
                f.write(
                    key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.TraditionalOpenSSL,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                )
            with open(CERT, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))
            logger.info("Certificate generated successfully (pure Python cryptography).")
        except ImportError:
            cmd = [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                KEY,
                "-out",
                CERT,
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=10.0.2.10",
                "-addext",
                "subjectAltName = IP:10.0.2.10,IP:127.0.0.1,DNS:localhost",
            ]
            try:
                subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                # fallback without -addext if openssl is older
                cmd_fallback = [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    KEY,
                    "-out",
                    CERT,
                    "-days",
                    "365",
                    "-nodes",
                    "-subj",
                    "/CN=10.0.2.10",
                ]
                subprocess.run(cmd_fallback, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            logger.info("Certificate generated successfully (openssl CLI).")


def handle_client(conn, addr):
    logger.info(f"[TLS CONNECT] Client connected: {addr}")
    pkt_count = 0
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            pkt_count += 1
            snippet = data[:24].decode(errors="replace").strip()
            logger.info(f"[{addr}] Pkt #{pkt_count} ({len(data)}B) '{snippet}' -> Echoing ACK")
            conn.sendall(data[:64])  # small echo, like an ACK
    except Exception as e:
        logger.debug(f"[{addr}] Disconnected: {e}")
    finally:
        logger.info(f"[TLS DISCONNECT] {addr} closed after {pkt_count} packets")
        conn.close()


def serve_tls(ctx, raw, addr):
    raw.settimeout(10)  # a stalled handshake must not hold its thread forever
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
    except OSError as e:
        logger.debug(f"[{addr}] Handshake failed: {e}")
        raw.close()
        return
    conn.settimeout(None)
    handle_client(conn, addr)


def main():
    ensure_certs()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(50)
    logger.info(f"TLS server listening on {HOST}:{PORT}")
    while True:
        raw, addr = sock.accept()
        threading.Thread(target=serve_tls, args=(ctx, raw, addr), daemon=True).start()


if __name__ == "__main__":
    main()
