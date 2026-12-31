# BankLink-PQ — External Testing & Judge Demonstration Guide

Beginner-friendly, step-by-step. Everything below uses the **actual**
credentials and commands from this repository — nothing is invented.

**Safety rule:** test **only** the staging server your team owns/authorizes,
with synthetic data. Never test any third-party or real banking system.
A request from the **same computer** (localhost) is a *rehearsal*, not an
external test — this guide always labels which is which.

---

## 1. All user IDs and passwords (from source code)

Source of truth: `src/backend/main.py` (`ROLE_PINS`, `ROLE_USERNAMES`).

### Development accounts (defaults when env vars are not set)

| Account | User ID (username) | Password/PIN | Role | Login URL |
|---|---|---|---|---|
| Bank A | `bank-a` | `1111` | Sender (REQUEST + TRANSFER) | `/bank-a` |
| Bank B | `bank-b` | `2222` | Receiver (OFFER) | `/bank-b` |
| Monitor | `monitor` | `7777` | Judge screen (RESET, view state) | `/monitor` (chooser page at `/` links to it) |

### Accounts that do **not** exist (verified in code)
- **No administrator account.** There is no admin role anywhere in the code.
- **No separate Security Dashboard login.** The "External Security Testing"
  evidence section lives **inside the Monitor page** — you view it after
  logging in as `monitor`.
- **No hacker/attacker bank account.** The Security Testing page (`/hacker`)
  has **no login at all** (by design — an external attacker has no account).
  Attacks from outside arrive as unauthenticated or wrongly-authenticated
  API requests, which is exactly how a real external attacker appears.
- **No production accounts.** Production = whatever secure values your team
  sets in environment variables (below). There are no built-in production
  credentials, and no private keys/tokens are listed here (never share those).

### Staging accounts (you create them — template has placeholders only)
In `staging/.env.example` the values are placeholders like
`change-me-synthetic-staging-pin` — **these are not real passwords.**
Create real staging credentials like this:

```bash
openssl rand -hex 32   # use output as BANKLINK_TOKEN_SECRET (keep secret!)
```

Set in `staging/.env.staging` (never commit this file):
`BANKLINK_BANK_A_PIN`, `BANKLINK_BANK_B_PIN`, `BANKLINK_MONITOR_PIN`
(choose long synthetic test PINs), and optionally rename usernames with
`BANKLINK_BANK_A_USERNAME`, `BANKLINK_BANK_B_USERNAME`,
`BANKLINK_MONITOR_USERNAME`. With `BANKLINK_ENV=staging` (set by compose)
the app **refuses to start** if these are missing — no insecure defaults.

### External Tester accounts
The tester uses the same three synthetic accounts (flags
`--bank-a-pin` etc. or env `BANKLINK_TESTER_BANK_A_PIN`...). For the LAN
demo the defaults `1111/2222/7777` work; for staging you must pass the
staging PINs you created above.

---

## 2. External testing setup

**Which computer runs what:**
- **Server computer** (presenter laptop *or* your VPS): runs BankLink-PQ.
  Judges watch Bank A / Bank B / Monitor here.
- **Tester computer** (your second laptop, *separate machine*): runs only
  `external_tester/banklink_tester.py`. This is the "external attacker."

### Option A — LAN demo (easiest for a hackathon, same Wi-Fi)
1. Server laptop: `BANKLINK_HOST=0.0.0.0 python run.py` → app on port **8000**.
   Note its LAN IP (e.g. `192.168.1.10`). Allow Python in the firewall.
2. Tester laptop: join the **same Wi-Fi**, clone/pull this repo.
3. Tester runs (see §3). Because it's a different machine, the server records
   the tester laptop's **real LAN IP** — genuine external-origin requests
   from the tester's point of view. Call it "separate device on the LAN,"
   not "internet attack."

### Option B — Real staging (internet-facing, your own host only)
1. **Server:** a VPS/VM your team controls (or any host you own). Minimum:
   1–2 vCPU, 2 GB RAM, Docker installed. Point a DNS name you own
   (e.g. `banklink-staging.your-domain`) at it (A record).
2. **Certificates:** obtain a cert for that hostname in `staging/certs/`
   (`fullchain.pem` + `privkey.pem`) — e.g. Let's Encrypt
   (`certbot certonly --standalone -d <host>`), or your provider's process.
   A self-signed cert works for rehearsal but browsers/tester will warn.
3. **Deploy:**
   ```bash
   cd staging
   cp .env.example .env.staging   # set token secret + staging PINs/usernames
   # place fullchain.pem + privkey.pem into ./certs/
   docker compose up -d --build
   ```
   Nginx serves **80→443 redirect** and **HTTPS on 443 (TLS 1.3 only)**;
   the app container's port 8000 is **not published** (reachable only via nginx).
4. **Firewall:** open only 80 + 443 (e.g. `sudo ufw allow 80,443/tcp`).
   SSH itself restricted to your team. Never expose dev machines/databases.
5. **Audit log:** persists at `staging/logs/audit.jsonl` on the host.
6. **Tester computer:** anywhere on the internet with Python 3.11+; clone the
   repo and run the tester against `https://<staging-host>`.

Environment variables (staging): `BANKLINK_ENV=staging` (set by compose),
`BANKLINK_TOKEN_SECRET`, `BANKLINK_BANK_A/B_PIN`, `BANKLINK_MONITOR_PIN`,
optional `BANKLINK_*_USERNAME`, optional
`BANKLINK_EXPECTED_BANK_B_MLKEM_SPKI_PIN`, `BANKLINK_AUDIT_LOG_PATH=/app/logs/audit.jsonl`.

---

## 3. Step-by-step external penetration tests

Most tests run automatically: the tester executes them in order and prints
PASS/FAIL with the **real HTTP response**. One command (LAN example):

```bash
python3 external_tester/banklink_tester.py \
  --target http://192.168.1.10:8000 \
  --allow-host 192.168.1.10 \
  --confirm-authorization --allow-insecure-local
```

HTTPS staging example (no `--allow-insecure-local`):
`--target https://banklink-staging.your-domain --allow-host banklink-staging.your-domain --confirm-authorization --bank-a-pin <staging-pin> ...`

After the run: open **Monitor → "External Security Testing"** — A: tester
source IP, B: timestamped events, C/D: results, E: raw evidence lines,
F: final assessment. Audit file evidence: `grep <ip> staging/logs/audit.jsonl`.

| # | Test (tester name) | What it checks | Expected response | Where to observe | PASS means |
|---|---|---|---|---|---|
| 1 | Unauthorized login (`invalid_authentication`, repeated manually) | Wrong PIN rejected | `401 invalid_pin` | Tester console; Monitor B (Failed login attempt); audit log `auth_result=FAILURE` | 401 **and** event logged |
| 2 | Invalid credentials (`invalid_role_login`, wrong username) | Nonexistent role `hacker` / wrong username rejected | `401` | Tester; Monitor B | 401 |
| 3 | Unauthorized API access (`missing_authentication`) | State without token | `401` | Tester; Monitor B/C | 401 |
| 4 | Invalid authentication (`invalid_authentication`) | Wrong PIN | `401` | Tester; Monitor B | 401 |
| 5 | Invalid sender identity (`unauthorized_sender_role`) | Bank B token tries to send a REQUEST | `403` | Tester; Monitor B | 403 (role matrix) |
| 6 | Modified transaction payload | Tampered ciphertext/header in a captured envelope | Execute in-app: open `/hacker` after a transfer → Tamper Lab **Modified payload / Tampered header** buttons (SIMULATION), or unit test `test_receiver_pipeline_rejects_tampered_envelopes` — real receiver rejects with `bad_signature` | Hacker page result + Monitor TAMPER LAB event; pytest output | Rejected at ML-DSA-87 verify |
| 7 | Invalid digital signature | Garbage/untrusted-key signature on envelope | Tamper Lab **Invalid signature / Untrusted key** buttons, or same unit test: `bad_signature` | Hacker page + Monitor; pytest output | Rejected |
| 8 | Replayed transaction (`duplicate_transaction_offer_reuse`) | Reuse the one-time OFFER to send twice | 2nd send `400 offer_used` | Tester; Monitor C | 400 offer_used |
| 9 | Duplicate transaction | Same as #8 (duplicate submission) | `400 offer_used` | Tester; Monitor C | 400 |
| 10 | Incorrect Bank B public-key pin (`bank_b_spki_pin_published` + optional misprovision demo) | Server publishes Bank B ML-KEM SPKI pin (SHA-256 DER, 64 hex); a mismatched expected pin fails transfers closed | Pin present; with env pin deliberately wrong (`BANKLINK_EXPECTED_BANK_B_MLKEM_SPKI_PIN=00…00`, restart staging) a transfer is rejected `400 spki_pin_mismatch` and logged — then remove the env var and restart | Tester; Monitor B/F (SPKI row) | Pin published **and** mismatch rejected/recorded |
| 11 | Corrupted encrypted message | Flipped ciphertext byte, re-signed in lab test | Tamper Lab **GCM tag** button (re-signed corruption), or unit test: `decrypt_failed` (AES-GCM tag) | Hacker page: component=AES-256-GCM; Monitor TAMPER LAB event | Rejected at AES-GCM |
| 12 | Invalid session (`tampered/expired_session_token`, `malformed_session_token`) | Bit-flipped / expired / malformed token | `401` | Tester; Monitor B | 401 |
| 13 | Unauthorized receiver access (`unauthorized_receiver_role`) | Monitor token tries to issue an OFFER; bank-a token likewise (manual curl) | `403` | Tester; Monitor B | 403 |
| 14 | Network & HTTPS (`tls_server_identity`, `health_endpoint`, `crypto_probe`) | Real TLS handshake + cert identity for the staging host; app health; exact PQ profile | Valid cert for host, TLS 1.3 via nginx; health 200 | Tester console (cipher/version); `curl -I https://<host>` for headers | Cert valid for host; no 5xx leak |

Manual extras you can show judges (optional, all against your own staging):
- Wrong PIN 6× quickly → 6th+ returns `429` rate-limit (Monitor: Rate limit hit).
- `curl -X POST <host>/api/login -d '{"role":"bank-a","username":"bank-a","pin":"0000"}'` → 401.
- Oversized body → `413` (tester covers this).

**How you know a defence *really* worked:** the control that produced the
rejection must match the test (401=auth, 403=role matrix, 400 offer_used=
one-use offer, spki_pin_mismatch=pin check, decrypt_failed/bad_signature=
crypto checks). A rejection for the wrong reason is **not** a PASS for that
control — the tester and unit tests check the specific codes above.

---

## 4. Attacker-vs-defender demonstration (what judges see)

- **EXTERNAL TESTER (your laptop):** runs the tester / curl commands — real
  requests leave the tester machine and hit the server.
- **BANKLINK-PQ (server):** validates PIN/username, role, token, body size,
  SPKI pin, signatures, AES-GCM tag, one-use offers — and rejects.
- **MONITOR:** the same events appear live with timestamp, source IP,
  category, and rejection reason (sections A–F) — plus the audit JSONL file.
- **Honest distinctions to point out:**
  - Legitimate success: tester `legitimate_transaction` PASS (200, receipt) + Monitor transfer appears.
  - Rejected unauthorized: PASS rows above with specific codes.
  - Detected violations: Failed-login / Rate-limit / SPKI-rejected events in Monitor B.
  - Failed controls: none observed in the recorded run (say exactly that — "none observed," never "impossible").
  - Unresolved: Monitor F OPEN rows — TLS enforcement is at the nginx layer (verify certs at staging), and single-process key custody (demo hosting). Also known: metadata is visible to a network observer; banking state is in-memory (audit log persists).

## 5. Exact judge-demo order (~10 minutes)

1. **Server laptop:** start app (LAN: `BANKLINK_HOST=0.0.0.0 python run.py`;
   staging: `cd staging && docker compose up -d`).
2. **Server laptop browser:** open the chooser page (`/`), click **Open** on
   Security Monitor, then sign in there as `monitor`/`7777`. Leave it open —
   this is the judges' evidence screen.
3. **Bank A laptop/screen:** login `bank-a`/`1111`, send REQUEST.
4. **Bank B screen:** login `bank-b`/`2222`, issue OFFER.
5. **Bank A:** send the encrypted file → receipt. Say: "Normal banking works."
6. **Tester laptop:** run the External Tester command (§3). Narrate each PASS
   line as it prints; point at the real HTTP codes.
7. **Monitor:** refresh/scroll to *External Security Testing* — show the
   tester laptop's IP in A, the events in B, counts in D, evidence in E.
8. **Optional advanced (30 s):** SPKI misprovision demo (#10) — only if you
   rehearsed it; restore the env var afterwards.
9. **Finish:** run one more legitimate Bank A→B transfer. Say: "After every
   attack, legitimate transfers still work — and every attempt is on record."
10. Close with honesty: "PQ crypto protects content and signatures; the web
    app around it still needs testing, logging and patching — that's what
    this demonstration shows. We do not claim the system is unhackable."

## 6. Remaining weaknesses (state these honestly if asked)
- Demo PINs are low-entropy by design for LAN rehearsal; staging must use
  long env-set secrets/PINs (strict mode enforces presence, not strength).
- TLS is terminated at nginx/Vercel, not enforced by the app itself.
- Bank A/B keys live in one process (demo hosting); split custody is future work.
- Banking state is in-memory (keys/offers reset on restart); audit log persists as JSONL.
- Any valid token can read `/api/state` (demo design) — don't demo real data.
- Metadata (sender, filename, sizes, hashes) remains observable on the wire.
- No raw-envelope injection endpoint exists (by design): payload/signature/
  ciphertext tamper rejection is proven by unit tests, not by external injection.
