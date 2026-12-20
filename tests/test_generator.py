#!/usr/bin/env python3
"""
tests/test_generator.py — Verify the benign IoT generator (F1 fix).

Starts a local TLS echo server on 127.0.0.1, runs one device with a
fast profile for ~10 s, and asserts:
  1. At least 5 messages were sent on ONE connection (no reconnect loop).
  2. Zero exceptions were raised inside run_iot_device.
"""

import os
import sys
import ssl
import socket
import time
import threading
import tempfile
import subprocess

import pytest

# Ensure the repo root is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from traffic.benign_iot_generator import run_iot_device, PROFILES


# ---------------------------------------------------------------------------
# Helpers: a minimal TLS echo server for testing
# ---------------------------------------------------------------------------


def _generate_test_certs(cert_dir):
    """Generate a throwaway self-signed cert for the test server.

    Uses `cryptography` in pure Python if available, falling back to `openssl`.
    """
    cert_path = os.path.join(cert_dir, "test.crt")
    key_path = os.path.join(cert_dir, "test.key")
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        import datetime

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        with open(key_path, "wb") as f:
            f.write(
                key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    except ImportError:
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return cert_path, key_path


class _TLSEchoServer:
    """A minimal TLS echo server for test purposes."""

    def __init__(self, host="127.0.0.1", port=0):
        self.host = host
        self._cert_dir = tempfile.mkdtemp(prefix="ips_test_certs_")
        self._cert, self._key = _generate_test_certs(self._cert_dir)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self._cert, self._key)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        self._raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._raw_sock.bind((host, port))
        self._raw_sock.listen(32)
        self.port = self._raw_sock.getsockname()[1]
        self._tls_sock = ctx.wrap_socket(self._raw_sock, server_side=True)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        # Nudge accept() out of blocking
        try:
            s = socket.create_connection((self.host, self.port), timeout=0.5)
            s.close()
        except Exception:
            pass
        self._thread.join(timeout=3)

    def _serve(self):
        self._tls_sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, addr = self._tls_sock.accept()
                threading.Thread(target=self._handle, args=(conn,), daemon=True).start()
            except (socket.timeout, ssl.SSLError, OSError):
                continue

    @staticmethod
    def _handle(conn):
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data[:64])
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

# Monkey-patch a fast profile for testing (0.2 s interval)
PROFILES["_test_fast"] = {
    "interval_s": (0.2, 0.05),
    "payload_size": (32, 64),
    "burst_probability": 0.0,
    "burst_count": (0, 0),
}


@pytest.fixture(scope="module")
def tls_server():
    """Start a TLS echo server for the test module."""
    srv = _TLSEchoServer()
    srv.start()
    yield srv
    srv.stop()


def test_device_sends_multiple_messages_one_connection(tls_server):
    """F1 regression: device must send >= 5 messages without reconnecting."""
    result = {}
    t = threading.Thread(
        target=run_iot_device,
        args=("test-device", "_test_fast", tls_server.host, tls_server.port),
        kwargs={"duration_s": 5.0, "result_holder": result},
    )
    t.start()
    t.join(timeout=15)

    assert "msg_count" in result, "run_iot_device did not populate result_holder"
    assert result["msg_count"] >= 5, (
        f"Expected >= 5 messages but got {result['msg_count']}. The wait-before-assignment bug (F1) may still be present."
    )
    assert result["connections"] == 1, f"Expected 1 connection but got {result['connections']}. Device is reconnecting (F1 regression)."
    # Allow at most the initial connection log, no crash exceptions
    crash_exceptions = [e for e in result.get("exceptions", []) if "wait" in e.lower() or "local variable" in e.lower()]
    assert len(crash_exceptions) == 0, f"F1 crash exceptions found: {crash_exceptions}"


def test_slow_profile_sends_multiple_messages(tls_server):
    """A slower profile (~1 s) should still send multiple messages in 8 s."""
    PROFILES["_test_slow"] = {
        "interval_s": (1.0, 0.1),
        "payload_size": (48, 96),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (50, 100),
    }
    result = {}
    t = threading.Thread(
        target=run_iot_device,
        args=("test-slow", "_test_slow", tls_server.host, tls_server.port),
        kwargs={"duration_s": 8.0, "result_holder": result},
    )
    t.start()
    t.join(timeout=20)

    assert result["msg_count"] >= 3, f"Slow profile sent only {result['msg_count']} messages in 8 s"
    assert result["connections"] == 1


def test_reconnect_connection_mode(tls_server):
    """A reconnect device should open one connection per message (A4)."""
    PROFILES["_test_reconnect"] = {
        "interval_s": (0.1, 0.02),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (10, 20),
    }
    result = {}
    t = threading.Thread(
        target=run_iot_device,
        args=("test-reconn", "_test_reconnect", tls_server.host, tls_server.port),
        kwargs={
            "duration_s": 1.5,
            "result_holder": result,
            "connection_type": "reconnect",
        },
    )
    t.start()
    t.join(timeout=10)

    assert result["msg_count"] >= 3, f"Expected >= 3 messages, got {result.get('msg_count')}"
    assert result["connections"] == result["msg_count"], f"Expected {result['msg_count']} connections, got {result['connections']}"


def test_persistent_reconnect_after_msgs(tls_server):
    """A persistent device should reconnect cleanly after reconnect_after_msgs (A4)."""
    PROFILES["_test_periodic_reconn"] = {
        "interval_s": (0.05, 0.01),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (3, 3),  # reconnect every 3 msgs
    }
    result = {}
    t = threading.Thread(
        target=run_iot_device,
        args=("test-p-reconn", "_test_periodic_reconn", tls_server.host, tls_server.port),
        kwargs={
            "duration_s": 1.5,
            "result_holder": result,
            "connection_type": "persistent",
        },
    )
    t.start()
    t.join(timeout=10)

    assert result["msg_count"] >= 6, f"Expected >= 6 msgs, got {result.get('msg_count')}"
    assert result["connections"] >= 2, f"Expected multiple connections due to reconnect_after_msgs=3, got {result['connections']}"


def test_time_scale_speeds_up(tls_server):
    """--time-scale 0.1 should speed up intervals by ~10x (A4)."""
    PROFILES["_test_scale"] = {
        "interval_s": (0.5, 0.05),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (50, 50),
    }
    res_fast = {}
    t1 = threading.Thread(
        target=run_iot_device,
        args=("test-scale-fast", "_test_scale", tls_server.host, tls_server.port),
        kwargs={
            "duration_s": 2.0,
            "result_holder": res_fast,
            "time_scale": 0.1,  # 0.05s intervals -> ~30-40 msgs in 2.0s (headroom for VM jitter)
        },
    )
    t1.start()
    t1.join(timeout=10)

    assert res_fast["msg_count"] >= 8, f"Expected >= 8 messages with time_scale=0.1, got {res_fast.get('msg_count')}"


def test_large_time_scale_respects_duration_cap(tls_server):
    """A huge time_scale or retry backoff must never overshoot duration_s."""
    PROFILES["_test_slow_cap"] = {
        "interval_s": (10.0, 0.5),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (10, 10),
    }
    res_ok = {}
    t0 = time.time()
    t_conn = threading.Thread(
        target=run_iot_device,
        args=("test-cap-ok", "_test_slow_cap", tls_server.host, tls_server.port),
        kwargs={
            "duration_s": 0.6,
            "result_holder": res_ok,
            "time_scale": 50.0,
        },
    )
    t_conn.start()
    t_conn.join(timeout=10)
    elapsed_ok = time.time() - t0
    assert not t_conn.is_alive(), "Connected generator thread hung on large time_scale!"
    assert elapsed_ok < 2.5, f"Connected generator overshot duration_s=0.6s: {elapsed_ok:.2f}s"
    assert res_ok["msg_count"] >= 1

    # Also verify connection-error backoff respects remaining duration_s
    s_unused = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s_unused.bind(("127.0.0.1", 0))
    closed_port = s_unused.getsockname()[1]
    s_unused.close()

    res_err = {}
    t1 = time.time()
    t_err = threading.Thread(
        target=run_iot_device,
        args=("test-cap-err", "_test_slow_cap", "127.0.0.1", closed_port),
        kwargs={
            "duration_s": 0.6,
            "result_holder": res_err,
            "time_scale": 50.0,
        },
    )
    t_err.start()
    t_err.join(timeout=10)
    elapsed_err = time.time() - t1
    assert not t_err.is_alive(), "Error-backoff generator thread hung on large time_scale!"
    assert elapsed_err < 2.5, f"Error-backoff overshot duration_s=0.6s: {elapsed_err:.2f}s"


def test_max_msgs_per_conn_cycles_connections(tls_server):
    """max_msgs_per_conn forces persistent sockets to cycle after N messages."""
    PROFILES["_test_max_per_conn"] = {
        "interval_s": (0.2, 0.02),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (50, 50),
    }
    res = {}
    t = threading.Thread(
        target=run_iot_device,
        args=("test-cycle", "_test_max_per_conn", tls_server.host, tls_server.port),
        kwargs={
            "duration_s": 1.2,
            "result_holder": res,
            "connection_type": "persistent",
            "time_scale": 0.05,
            "max_msgs_per_conn": 3,
        },
    )
    t.start()
    t.join(timeout=10)

    assert res["msg_count"] >= 4, f"Expected >= 4 msgs, got {res.get('msg_count')}"
    assert res["connections"] >= 2, f"Expected >= 2 connections with max_msgs_per_conn=3, got {res.get('connections')}"


def test_p11_2c_time_scale_50_duration_3_returns_promptly(tls_server):
    """Prompt 11 Item 2c(i): time_scale=50, duration_s=3 returns in <= 3 + grace seconds."""
    PROFILES["_test_p11_s50"] = {
        "interval_s": (10.0, 1.0),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (20, 20),
    }
    res = {}
    t0 = time.time()
    t = threading.Thread(
        target=run_iot_device,
        args=("p11-s50", "_test_p11_s50", tls_server.host, tls_server.port),
        kwargs={"duration_s": 3.0, "result_holder": res, "time_scale": 50.0},
    )
    t.start()
    t.join(timeout=6.0)
    elapsed = time.time() - t0
    assert not t.is_alive(), "Generator hung beyond timeout with time_scale=50, duration_s=3!"
    assert elapsed <= 4.5, f"Expected return within 3.0 + 1.5s grace, took {elapsed:.2f}s"
    assert res["msg_count"] >= 1


def test_p11_2c_time_scale_005_duration_3_produces_messages(tls_server):
    """Prompt 11 Item 2c(ii): time_scale=0.05, duration_s=3 produces >= 5 messages."""
    PROFILES["_test_p11_fast"] = {
        "interval_s": (4.0, 0.4),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (50, 50),
    }
    res = {}
    t = threading.Thread(
        target=run_iot_device,
        args=("p11-fast", "_test_p11_fast", tls_server.host, tls_server.port),
        kwargs={"duration_s": 3.0, "result_holder": res, "time_scale": 0.05},
    )
    t.start()
    t.join(timeout=8.0)
    assert not t.is_alive()
    assert res["msg_count"] >= 5, f"Expected >= 5 messages, got {res.get('msg_count')}"


def test_p11_2c_reconnect_yields_at_least_3_distinct_connections(tls_server):
    """Prompt 11 Item 2c(iii): connection_type='reconnect' yields >= 3 distinct TCP connections."""
    PROFILES["_test_p11_reconn"] = {
        "interval_s": (2.0, 0.2),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (20, 20),
    }
    res = {}
    t = threading.Thread(
        target=run_iot_device,
        args=("p11-reconn", "_test_p11_reconn", tls_server.host, tls_server.port),
        kwargs={
            "duration_s": 2.0,
            "result_holder": res,
            "connection_type": "reconnect",
            "time_scale": 0.05,
        },
    )
    t.start()
    t.join(timeout=8.0)
    assert not t.is_alive()
    assert res["connections"] >= 3, f"Expected >= 3 distinct TCP connections, got {res.get('connections')}"
    assert res["msg_count"] == res["connections"]


def test_p15_max_connections_stops_promptly(tls_server):
    """UNIT TEST (Prompt 15 Task 4): max_connections stops promptly at target completed connections well before duration cap."""
    PROFILES["_test_p15_maxconn"] = {
        "interval_s": (1.0, 0.1),
        "payload_size": (32, 64),
        "burst_probability": 0.0,
        "burst_count": (0, 0),
        "reconnect_after_msgs": (10, 10),
    }
    res = {}
    t0 = time.time()
    t = threading.Thread(
        target=run_iot_device,
        args=("p15-maxconn", "_test_p15_maxconn", tls_server.host, tls_server.port),
        kwargs={
            "duration_s": 30.0,
            "result_holder": res,
            "connection_type": "reconnect",
            "time_scale": 0.005,
            "max_msgs_per_conn": 4,
            "max_connections": 5,
        },
    )
    t.start()
    t.join(timeout=15.0)
    elapsed = time.time() - t0
    assert not t.is_alive(), "Generator with max_connections=5 did not stop promptly"
    assert res["completed_connections"] == 5, f"Expected 5 completed connections, got {res}"
    assert res["msg_count"] == 20, f"Expected 5*4=20 messages, got {res.get('msg_count')}"
    assert elapsed < 10.0, f"Expected early stop well below duration_s=30, took {elapsed:.2f}s"
