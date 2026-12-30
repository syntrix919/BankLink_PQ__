#!/usr/bin/env python3
"""Launch the BankLink-PQ local web console and FastAPI backend."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import uvicorn

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def main() -> None:
    # BANKLINK_HOST=0.0.0.0 exposes the app on a LAN for the multi-laptop
    # demo. Default stays loopback-only for local use.
    # Optional TLS for LAN runs:
    #   BANKLINK_SSL_CERTFILE=cert.pem BANKLINK_SSL_KEYFILE=key.pem python run.py
    # (without certs the LAN demo serves HTTP — use it only on a trusted
    # Wi-Fi/hotspot; Vercel deployments are HTTPS by the platform.)
    tls: dict[str, str] = {}
    cert = os.environ.get("BANKLINK_SSL_CERTFILE")
    key = os.environ.get("BANKLINK_SSL_KEYFILE")
    if cert and key:
        tls = {"ssl_certfile": cert, "ssl_keyfile": key}
    uvicorn.run(
        "backend.main:app",
        host=os.environ.get("BANKLINK_HOST", "127.0.0.1"),
        port=int(os.environ.get("BANKLINK_PORT", "8000")),
        reload=False,
        **tls,
    )


if __name__ == "__main__":
    main()
