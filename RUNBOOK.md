# BankLink-PQ — RUNBOOK (added 2026-12-28)

Synthetic-data research PoC. No real banks, payments, customer data, production keys. Not FIPS-validated/certified.

## 1) Local dashboard demo (works as single-process simulation of Bank A + Bank B)
Prereqs: Python 3.12 recommended.
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python scripts/crypto_capability_probe.py
python run.py
```
Open http://127.0.0.1:8000
- Probe SUCCESS = `"exact_profile_ready": true` (all ML-KEM-1024, ML-DSA-87, X25519, AES-256-GCM, HKDF-SHA-384, SHA-384, JCS probes true). If false, your cryptography/OpenSSL build lacks a primitive — record versions from the JSON output.
- Demo flow in UI: REQUEST -> OFFER -> TRANSFER -> RECEIPT. Then Key Directory, Runtime Probe, Tamper Lab (replay / flip_ciphertext / corrupt_signature / tamper_header / non_canonical_json / expired).

## 2) Tests
```bash
pip install -r requirements-test.txt
python -m pytest tests -q
```
Windows import errors: set PYTHONPATH=src first (`$env:PYTHONPATH="src"`). Record the actual summary line; do not claim counts not seen.

## 3) Two-laptop demo — Plan A mirror mode (available now)
Presenter laptop: `BANKLINK_HOST=0.0.0.0 python run.py` (Windows PowerShell: `$env:BANKLINK_HOST="0.0.0.0"; python run.py`).
Second laptop on same Wi-Fi/hotspot opens `http://<presenter-LAN-IP>:8000`.
Honest label: both browsers view the SAME single-process simulation; crypto transfer happens inside backend/service.py. Use for judging flow + tamper-lab attacks.
Allow Python through firewall if prompted. Synthetic data only.

## 4) Two-laptop real TLS transfer — Plan B status
Components exist: src/banklink_transport/tls_config.py (TLS 1.3, optional mTLS), certificates.py (dev CA, DNS SANs bank-a.local/bank-b.local only — no IP SAN; use hosts entries), https_server.py, secure_storage.py (SQLite + AES-256-GCM).
KNOWN GAP: https_server persists only REQUEST; OFFER/TRANSFER/RECEIVE/RECEIPT/ABORT currently return 501 after validation. Sender/receiver split with persisted keys + envelope receiver endpoint is integration work (see README Limitations). Do not demo Plan B as completed until wired + tested.
Dev certs: `python scripts/generate_dev_certs.py` — fixed 2026-12-28 so committed public certs (no keys) no longer block fresh-clone generation. NEVER commit *.key.pem.

## 5) Deployment notes
- Vercel: vercel.json (framework fastapi) + api/index.py entrypoint (added 2026-12-28) + root requirements.txt (added 2026-12-28). WARNING: backend state is in-memory (keys regenerate per cold start, offers/transfers/replay not persistent, multi-instance unsafe) and demo APIs unauthenticated — treat any Vercel URL as ephemeral demo only, check /api/health, expect possible cold-start failures. Send build logs if it fails.
- Cloudflare Pages cannot run this Python FastAPI backend as-is; static-only deploy would break API calls. Do not present it as working prototype proof.
- Local run + probe output is the primary prototype proof.

## 6) Security notes
- Hybrid envelope profile BLPQ-local-candidate-1 is a local candidate, not a standardised/approved hybrid — independent review required (see hybrid.py/envelope.py docstrings).
- Never commit private keys, seeds, .env, databases. .gitignore covers *.key.pem etc.; check `git status` before every push.
- TLS dev certificates are RSA-3072 classical certs for lab transport only; application-layer PQ envelope + ML-DSA signatures are the document protection. Do not claim PQ TLS certificates or a proven negotiated PQ TLS group without captured app-handshake evidence.

## 7) Troubleshooting — send back exactly
Command run + full error text/screenshot + OS + Python version + probe JSON. Then fixes are made against actual errors.
