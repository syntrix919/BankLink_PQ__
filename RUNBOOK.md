# BankLink-PQ — RUNBOOK (added 2026-12-28)

Synthetic-data research PoC. No real banks, payments, customer data, production keys. Not FIPS-validated/certified.

## 1) Local dashboard demo (works as single-process simulation of Bank A + Bank B)
Prereqs: Python 3.11+ / 3.12 recommended.
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python scripts/crypto_capability_probe.py
python run.py
```
Open http://127.0.0.1:8000 (Security Monitor — judge screen) · /bank-a (Bank A sender) · /bank-b (Bank B receiver) · /attack (Attacker console)
- Probe SUCCESS = `"exact_profile_ready": true` (all ML-KEM-1024, ML-DSA-87, X25519, AES-256-GCM, HKDF-SHA-384, SHA-384, JCS probes true). If false, your cryptography/OpenSSL build lacks a primitive — record versions from the JSON output.
- Demo flow in UI: Bank A edits/uploads a JSON file -> Send signed REQUEST -> Bank B (inbox) Verify & issue OFFER -> Bank A Encrypt & send TRANSFER -> Bank B decrypts live + signed RECEIPT. Then Tamper Lab (replay / flip_ciphertext / corrupt_signature / tamper_header / non_canonical_json / expired) — every attack must be blocked.
- Each URL is locked to its own dashboard (no tabs). Final demo setup is 3 laptops (next section): Laptop 1 = /bank-a, Laptop 2 = /bank-b, Laptop 3 = /attack + /monitor in two browser tabs. Root `/` is the Security Monitor judge screen. There is no separate overview screen.
- Hacker Lab (Attacker console /attack, after a transfer): Sniff (wire capture = ciphertext+metadata, document NOT leaked) -> Decrypt (attacker's own ML-KEM/X25519 keys + guessed AES key all fail) -> MITM modify (blocked by ML-DSA-87 signature + AES-GCM tag) -> Fake Bank impersonation (blocked: needs Bank A's real ML-DSA-87 signature) -> Replay (blocked: burned transfer_id + one-use offer). Metadata IS visible to a network observer — say so honestly; document content is the protected part.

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
- **Laptop 3 — Attacker tool:** `http://<presenter-IP>:8000/hacker` (alias `/attack`) → separate standalone attacker website, **no login/no account**: a live network-capture feed auto-detects transfers as they cross the network, then Sniff → Decrypt → MITM → Fake Bank → Replay attack buttons act on the captured transfer (terminal-style output). Attacks come from outside the bank system and are rate-limited + audit-logged server-side.
- **Judge screen — Security Monitor:** `http://<presenter-IP>:8000/monitor` → login (**PIN 7777**) → "Did we catch the hacker?" verdict banner + stats + attack log + live activity, live. After a transfer from Laptop 1, attack from Laptop 3 and watch the monitor verdict stay green: HACKER CAUGHT & BLOCKED, data leaked 0 times.
Each laptop opens its own separate website (bank_a.html / bank_b.html / monitor.html / hacker.html — literally no other role's UI in the page). Bank/monitor login is verified on the server (`POST /api/login`, 12-hour tokens persisted in `localStorage` so refresh/new tabs stay signed in until logout, per-role authorization, login rate-limit) — PINs overridable via `BANKLINK_BANK_A_PIN` / `BANKLINK_BANK_B_PIN` / `BANKLINK_MONITOR_PIN`. The hacker tool has no login (external attacker) but its capture/attack endpoints are rate-limited. Optional LAN TLS: `BANKLINK_SSL_CERTFILE` + `BANKLINK_SSL_KEYFILE`.
- Judge screen: `http://<presenter-IP>:8000/monitor` (PIN 7777) on Laptop 3's second tab — includes the live transfer map (packet animates Bank A → Bank B; hacker grabs are shield-blocked on screen). Root `/` shows the same monitor.
Dashboards poll `/api/state` every ~1.5s, so a step/attack on one laptop appears on the others within seconds. Logout button on each bank dashboard returns to its login screen.

## 4) Two-laptop real TLS transfer — Plan B status (roadmap, NOT implemented)
Not in this repo: there is no src/banklink_transport/ TLS/mTLS server or SQLite custody store in the current tree. Plan B = run Bank A service and Bank B service as separate processes/hosts, each with its own persisted keys, exchanging the same envelopes over TLS 1.3 (optionally mTLS). Do not demo Plan B as completed until wired + tested.

## 5) Deployment notes
- Vercel: vercel.json (framework fastapi) + api/index.py entrypoint (imports src/backend/main.py:app) + root requirements.txt. Push to GitHub -> Vercel auto-deploys -> open your *.vercel.app link: `/` + `/monitor` Security Monitor, `/bank-a`, `/bank-b`, `/attack` (banks/monitor need PIN login: 1111/2222/7777 or env overrides; /hacker needs none. Auth tokens are stateless HMAC-signed so logins survive Vercel instance switches — set `BANKLINK_TOKEN_SECRET` in Vercel env vars for a production-grade secret; the built-in demo default works without it). WARNING: backend state is in-memory (keys regenerate per cold start, offers/transfers/replay not persistent, multi-instance unsafe) — treat any Vercel URL as ephemeral demo only, check /api/health, expect possible cold-start failures. Send build logs if it fails.
- Cloudflare Pages cannot run this Python FastAPI backend as-is; static-only deploy would break API calls. Do not present it as working prototype proof.
- Local run + probe output is the primary prototype proof.

## 6) Security notes
- Hybrid envelope profile BLPQ-local-candidate-1 is a local candidate, not a standardised/approved hybrid — independent review required (see src/backend/crypto.py docstring).
- Never commit private keys, seeds, .env, databases. .gitignore covers *.key.pem etc.; check `git status` before every push.
- TLS dev certificates are RSA-3072 classical certs for lab transport only; application-layer PQ envelope + ML-DSA signatures are the document protection. Do not claim PQ TLS certificates or a proven negotiated PQ TLS group without captured app-handshake evidence.

## 7) Troubleshooting — send back exactly
Command run + full error text/screenshot + OS + Python version + probe JSON. Then fixes are made against actual errors.
