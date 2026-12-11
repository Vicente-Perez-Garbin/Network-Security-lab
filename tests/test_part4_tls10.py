"""This file only checks that the TLS 1.0 environment is reachable. Run inside the attacker
workspace with:

    docker compose up -d tls10-server tls10-attacker tls10-client
    docker compose exec tls10-attacker python3 -m pytest -q tests/test_part4_tls10.py
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

OPENSSL = os.environ.get("TLS10_OPENSSL", "/usr/local/ssl/bin/openssl")
HOST = os.environ.get("TLS10_HOST", "tls10-server")
PORT = os.environ.get("TLS10_PORT", "4433")


def _s_client() -> str:
    if not Path(OPENSSL).exists():
        pytest.skip(f"historical OpenSSL not present at {OPENSSL}; run in tls10-attacker")
    request = f"GET / HTTP/1.0\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
    try:
        proc = subprocess.run(
            [OPENSSL, "s_client", "-connect", f"{HOST}:{PORT}", "-tls1", "-ign_eof"],
            input=request,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
    except (subprocess.TimeoutExpired, OSError) as error:
        pytest.fail(f"tls10-server not reachable at {HOST}:{PORT} ({error}); start the stack")
    except subprocess.CalledProcessError as error:
        pytest.fail(
            f"TLS connection to {HOST}:{PORT} failed (exit {error.returncode}):\n"
            f"{error.stdout}{error.stderr}"
        )
    transcript = proc.stdout + proc.stderr
    if "CONNECTED" not in transcript:
        pytest.fail(f"tls10-server not reachable at {HOST}:{PORT}; start the stack")
    return transcript


def test_server_negotiates_tls10() -> None:
    transcript = _s_client()
    assert "Protocol  : TLSv1" in transcript, "server did not negotiate TLS 1.0"


def test_server_returns_application_data() -> None:
    transcript = _s_client()
    assert "HTTP/1.0 200" in transcript or "s_server" in transcript, (
        "no application response over the TLS 1.0 session"
    )
