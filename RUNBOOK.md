# BankLink-PQ — RUNBOOK (added 2026-12-28)

Synthetic-data research PoC. No real banks, payments, customer data, production keys. Not FIPS-validated/certified.

## 1) Local dashboard demo (works as single-process simulation of Bank A + Bank B)
Prereqs: Python 3.13+ (see `pyproject.toml`).
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python scripts/crypto_capability_probe.py
python run.py
```
Open http://127.0.0.1:8000 (sign-in page) · after sign-in each role reaches only its own dashboard: `/bank-a` (Bank A sender) · `/bank-b` (Bank B receiver) · `/monitor` (Security Monitor). There is no `/attack` or `/hacker` page.
- Probe SUCCESS = `"exact_profile_ready": true` (all ML-KEM-1024, ML-DSA-87, X25519, AES-256-GCM, HKDF-SHA-384, SHA-384, JCS probes true). If false, your cryptography/OpenSSL build lacks a primitive — record versions from the JSON output.
- Demo flow in UI: Bank A edits/uploads a JSON file -> Send signed REQUEST -> Bank B (inbox) Verify & issue OFFER -> Bank A Encrypt & send TRANSFER -> Bank B decrypts live + signed RECEIPT. Security testing is external only (standalone External Security Tester from a separate machine; recorded by the Monitor) — there is no in-app Hacker/Tamper Lab.
- Each URL is locked to its own dashboard. Root `/` is the sign-in page; after sign-in, each laptop reaches only its own dashboard (`/bank-a`, `/bank-b`, or `/monitor`). Security testing is done externally via `external_tester/banklink_tester.py`.
- External testing: run `external_tester/banklink_tester.py` from a separate, allowlisted machine against staging (see EXTERNAL_TESTING_GUIDE.md). Tampered/expired tokens, wrong roles, replayed envelopes and forged signatures must all be rejected; metadata IS visible to a network observer — say so honestly; document content is the protected part.

## 2) Tests
```bash
pip install -r requirements-test.txt
python -m pytest tests -q
```
Windows import errors: set PYTHONPATH=src first (`$env:PYTHONPATH="src"`). Record the actual summary line; do not claim counts not seen.

## 3) Three-laptop demo — Bank A + Bank B + Attacker/Monitor (FINAL setup)
Presenter laptop runs the server: `BANKLINK_HOST=0.0.0.0 python run.py` (Windows PowerShell: `$env:BANKLINK_HOST="0.0.0.0"; python run.py`). Allow Python through the firewall if prompted. All 3 laptops on the same Wi-Fi/hotspot; find the presenter IP (Windows: `ipconfig`; macOS/Linux: `ip addr`) and open on each laptop:
- **Laptop 1 — Bank A:** `http://<presenter-IP>:8000/bank-a` → login screen, **PIN 1111** → Bank A dashboard only: paste file content (Ctrl+V into the box) or upload a .json file → Send REQUEST → Encrypt & Send TRANSFER.
- **Laptop 2 — Bank B:** `http://<presenter-IP>:8000/bank-b` → login screen, **PIN 2222** → Bank B dashboard only: Verify & issue OFFER, decrypted document + RECEIPT appear live.
- **External tester machine:** any separate authorized machine running `external_tester/banklink_tester.py` (allowlist + explicit confirmation). Its header-marked requests appear in the Monitor External Security Testing section with their real source IP.
- **Judge screen — Security Monitor:** `http://<presenter-IP>:8000/monitor` → login (**PIN 7777**) → verdict banner + stats + live activity + External Security Testing evidence.
Each laptop opens its own separate dashboard (`bank_a.html` / `bank_b.html` / `monitor.html` — literally no other role's UI in the page). Bank/monitor login is verified on the server (`POST /api/login`, 12-hour stateless HMAC tokens stored in an HttpOnly `bl_session` cookie for browsers or `X-Session-Token` for API clients, per-role authorization, login rate-limit) — PINs overridable via `BANKLINK_BANK_A_PIN` / `BANKLINK_BANK_B_PIN` / `BANKLINK_MONITOR_PIN`. Optional LAN TLS: `BANKLINK_SSL_CERTFILE` + `BANKLINK_SSL_KEYFILE`.
- Judge screen: `http://<presenter-IP>:8000/monitor` (PIN 7777) — includes the live transfer map (packet animates Bank A → Bank B; respects `prefers-reduced-motion`). Root `/` shows the sign-in page.
Dashboards poll `/api/state` every ~1.5s, so a step/attack on one laptop appears on the others within seconds. Logout button on each bank dashboard returns to its login screen.

## 4) Two-laptop real TLS transfer — Plan B status (roadmap, NOT implemented)
Not in this repo: there is no src/banklink_transport/ TLS/mTLS server or SQLite custody store in the current tree. Plan B = run Bank A service and Bank B service as separate processes/hosts, each with its own persisted keys, exchanging the same envelopes over TLS 1.3 (optionally mTLS). Do not demo Plan B as completed until wired + tested.

## 5) Deployment notes
- Vercel: vercel.json (framework fastapi) + api/index.py entrypoint (imports src/backend/main.py:app) + root requirements.txt. Push to GitHub -> Vercel auto-deploys -> open your *.vercel.app link: `/` sign-in page (role + username + PIN; dashboards are only served after sign-in, each role only reaches its own dashboard: 1111/2222/7777 or env overrides). There are no /hacker or /attack pages. Auth tokens are stateless HMAC-signed so logins survive Vercel instance switches — set `BANKLINK_TOKEN_SECRET` in Vercel env vars for a production-grade secret; the built-in demo default works without it). WARNING: backend state is in-memory (keys regenerate per cold start, offers/transfers/replay not persistent, multi-instance unsafe) — treat any Vercel URL as ephemeral demo only, check /api/health, expect possible cold-start failures. Send build logs if it fails.
- Cloudflare Pages cannot run this Python FastAPI backend as-is; static-only deploy would break API calls. Do not present it as working prototype proof.
- Local run + probe output is the primary prototype proof.

## 6) Security notes
- Hybrid envelope profile BLPQ-local-candidate-1 is a local candidate, not a standardised/approved hybrid — independent review required (see src/backend/crypto.py docstring).
- Never commit private keys, seeds, .env, databases. .gitignore covers *.key.pem etc.; check `git status` before every push.
- TLS dev certificates are RSA-3072 classical certs for lab transport only; application-layer PQ envelope + ML-DSA signatures are the document protection. Do not claim PQ TLS certificates or a proven negotiated PQ TLS group without captured app-handshake evidence.

## 7) Troubleshooting — send back exactly
Command run + full error text/screenshot + OS + Python version + probe JSON. Then fixes are made against actual errors.
