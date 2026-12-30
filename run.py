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
    # BANKLINK_HOST=0.0.0.0 enables the second-laptop browser-mirror demo
    # on a LAN. Default stays loopback-only for local use.
    uvicorn.run(
        "backend.main:app",
        host=os.environ.get("BANKLINK_HOST", "127.0.0.1"),
        port=int(os.environ.get("BANKLINK_PORT", "8000")),
        reload=False,
    )


if __name__ == "__main__":
    main()
