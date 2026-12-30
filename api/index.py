"""Vercel serverless entrypoint for BankLink-PQ.

Vercel's Python runtime serves the FastAPI app exported as `app` from this
file. Locally you don't need this — `python run.py` starts the same app.
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from backend.main import app  # noqa: E402,F401
