#!/usr/bin/env python3
"""Print the BankLink-PQ crypto capability probe as JSON.

Success looks like:  "exact_profile_ready": true
Run from the repo root:  python scripts/crypto_capability_probe.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from backend.crypto import probe_profile  # noqa: E402

if __name__ == "__main__":
    print(json.dumps(probe_profile(), indent=2))
