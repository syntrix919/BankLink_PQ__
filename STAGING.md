# BankLink-PQ — Authorized External Penetration Testing (Staging)

> **Start here for demo day:** `EXTERNAL_TESTING_GUIDE.md` (credentials, setup, numbered tests, judge script).

Status: **capability prepared, external assessment NOT yet performed.**
This runbook lets the team stand up an isolated staging copy of BankLink-PQ
on infrastructure the team controls, so an authorized tester on a separate
external network can assess it. Nothing here targets any third-party system.

## 1. Current exposure (verified by code inspection)

| Aspect | Actual behaviour |
|---|---|
| Bind address (local) | `127.0.0.1` by default (`run.py`); `BANKLINK_HOST=0.0.0.0` exposes on the LAN only |
| TLS | Optional in `run.py` via `BANKLINK_SSL_CERTFILE/KEYFILE`; Vercel terminates TLS at the platform. The app itself does not enforce HTTPS. |
| Public deployment path | Vercel (`vercel.json` + `api/index.py`) — public `*.vercel.app` URL **if the team deploys it**; state is in-memory/ephemeral per instance |
| Container/image config in repo | None before this change; see `staging/` (added for staging) |
| Authentication | Server-side role PINs (bank-a/bank-b/monitor) → stateless HMAC tokens, 12 h, logout denylist; 5 failed logins/IP/min → 429 + Monitor security event |
| Authorization | Per-endpoint role matrix in `src/backend/main.py` (`_require`) |
| External tester recording | The standalone tester marks genuine requests with `X-BankLink-Tester: 1`; the server records source IP + operation (`external_testing` in `/api/state`). There is no in-app attack/tamper lab; all testing is external. |
| Logging | Persistent JSONL audit log (`BANKLINK_AUDIT_LOG_PATH`, staging `./logs/audit.jsonl`) + in-memory Monitor feed |

What prevents genuine external testing today: no team-controlled Internet-facing
host, domain, or TLS certificate is provisioned; the app does not enforce HTTPS
on its own; logs/state do not survive restarts. `staging/` removes the
deployment gap; provisioning the host remains a team/infrastructure action.

## 2. Authorization checklist (complete BEFORE any external test)

- [ ] Written authorization naming the staging host/URL, owner, tester, window.
- [ ] Scope: staging URL only; synthetic identities/transactions only.
- [ ] Rules of engagement: no destructive tests, no denial-of-service, no
      credential theft/persistence, no third-party targets, stop conditions.
- [ ] Test accounts/PINs issued for the window; token secret generated fresh.
- [ ] Evidence handling agreed (Monitor export/screenshots, test records).

## 3. Stand up staging (team-controlled host)

```bash
cd staging
cp .env.example .env.staging        # set BANKLINK_TOKEN_SECRET + staging PINs
# place fullchain.pem and privkey.pem for the staging hostname into ./certs/
docker compose up -d --build
```

- Only nginx ports 80/443 are published; the app container port is private.
- HTTPS via `staging/nginx.conf` (**TLS 1.3 only**, HTTP→HTTPS redirect, HSTS, rate limiting, 1 MB body cap). The app runs with `BANKLINK_ENV=staging` (strict: refuses to start without env token secret + PINs) and writes a persistent JSONL audit log to `./logs/audit.jsonl` (event id, timestamp, source, category, operation, auth result, decision, reason, tx id — never secrets), which survives restarts.
- **Backup/recovery:** state is in-memory by design — snapshot the host/VM
  before the window; recovery = `docker compose restart` (fresh keys/state)
  or VM snapshot restore. Back up `.env.staging` and certs in the team's
  secret store (never in git).
- After the window: rotate token secret + PINs, revoke certs used only for
  testing if required, and tear down or re-snapshot the environment.

## 4. Test programme (OWASP Web Security Testing Guide mapping)

Execute only against the staging URL, from the tester's separate network:

| Area (WSTG) | BankLink-PQ target | Expected defence |
|---|---|---|
| External network exposure | Port/service scan of staging host within scope | Only 80/443 (nginx) reachable; app port private |
| Authentication (WSTG-ATHN) | Wrong PINs, role-as-hacker login | 401, 5/min lockout → 429, security event logged |
| Authorization (WSTG-ATHZ) | bank-b→request, monitor→offer, no-token calls | 403 / 401 per role matrix |
| Session management (WSTG-SESS) | Reuse after logout, tampered token | Denylist 401; HMAC mismatch 401 |
| Input validation (WSTG-INPV) | Oversized body, malformed JSON, bad filenames | 413 / generic errors, sanitization |
| Transaction integrity & crypto (WSTG-CRYP) | Duplicate-offer reuse, invalid inputs, SPKI pin publication/mismatch (unit-level receiver-pipeline tests) | REJECTED at signature/expiry/AES-GCM/replay/SPKI checks |
| TLS (WSTG-CRYP config) | `openssl s_client`, testssl-style checks on staging | TLS 1.3 only, valid chain for staging host, HSTS, HTTP→HTTPS redirect |
| Server config (WSTG-CONF) | Headers, error leakage, version banners | nosniff/DENY/no-referrer, generic 500s, `server_tokens off` |
| Logging/monitoring | Every attempt above | Visible in Monitor “External Security Testing” section with source IP, timestamp, category, result |

## 4b. External Security Tester (from the tester's own computer)

```bash
# On the tester's machine, against the AUTHORIZED staging URL only:
python3 external_tester/banklink_tester.py \
  --target https://<staging-host> \
  --allow-host <staging-host> \
  --confirm-authorization \
  --bank-a-pin <staging-bank-a-pin> --bank-b-pin <staging-bank-b-pin> \
  --monitor-pin <staging-monitor-pin> \
  --report external_test_report.json
```

The tester refuses to run without `--confirm-authorization` and an explicit
host allowlist, requires HTTPS (loopback HTTP only with
`--allow-insecure-local` for demos), verifies the TLS server identity, and
runs controlled checks (auth, authorization, sessions, oversized/invalid
input, SPKI pin publication, a legitimate synthetic transfer, duplicate
offer reuse). Every request is recorded
server-side with the tester's real source IP and appears in the Monitor
"External Security Testing" section. Local loopback rehearsal:
`--target http://127.0.0.1:8767 --allow-host 127.0.0.1 --allow-insecure-local`.

## 5. Judge demonstration script (Phase 6)

1. Bank A sends a legitimate request (`/bank-a`, PIN login).
2. Bank B verifies + issues the offer (`/bank-b`).
3. Bank A sends the encrypted file; receipt returns.
4. Monitor (`/monitor`) shows the transfer streaming in live.
5. **External only:** there is no in-app Hacker Lab/Tamper Lab. Run the
   standalone External Security Tester from a separate machine; its
   header-marked requests are recorded and shown in the Monitor.
6. **EXTERNAL:** the authorized tester, from a separate
   network, runs the §4 programme against the staging URL; the Monitor
   “External Security Testing” section records each request with its real
   source IP, category, and result.
7. Final report section (F) is read out: PASS rows cite recorded evidence;
   OPEN / verify-at-staging rows (SPKI pin verification at staging, TLS enforcement by app, single-process custody)
   are shown honestly.

## 6. What a professional assessment still needs

Independent tester (Arena cannot be both builder and assessor, and this
sandbox has no route to team infrastructure), signed RoE, prod-like staging,
evidence retention beyond the in-memory feed, remediation + retest cycle,
and independent cryptographic review of profile `BLPQ-local-candidate-1`.
Post-quantum cryptography protects transaction content/signatures; it does
**not** by itself make the surrounding web application immune to attack.
