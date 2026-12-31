# BankLink-PQ — Security Audit Checklist (code inspection + executed tests)

Date basis: repository state after the hardening pass described below.
Crypto profile frozen: `BLPQ-local-candidate-1` (ML-KEM-1024 + X25519 →
HKDF-SHA-384 → AES-256-GCM/AAD, ML-DSA-87, SHA-384, RFC 8785).

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | Bank A sender / Bank B receiver / Monitor separation | EXISTING | `/bank-a`, `/bank-b`, `/`+`/monitor`; role-enforced APIs |
| 2 | Security Testing & Attack Simulation (`/hacker`, `/attack`) | **REMOVED (owner direction)** | In-app Hacker Lab/Tamper Lab and their endpoints were removed; security testing is external only via the standalone External Tester (`external_tester/banklink_tester.py`), recorded by the Monitor. Receiver-side defences (signature/GCM/replay/SPKI) are covered by unit tests. |
| 3 | Hybrid PQ transaction lifecycle | EXISTING, PASS | REQUEST→OFFER→TRANSFER→RECEIPT tests; document round-trips exactly |
| 4 | ML-DSA-87 signature verification | IMPLEMENTED | `_bank_b_verify_decrypt` verifies ML-DSA-87 over canonical envelope before decryption; request/offer signatures verified on each step |
| 5 | AES-256-GCM integrity | IMPLEMENTED | AAD binds canonical header; decrypt failure raises `decrypt_failed` |
| 6 | Replay / duplicate protection | IMPLEMENTED | One-use offers (`offer_used`) + `seen_transfer_ids` uniqueness check |
| 7 | Bank B SPKI pinning | **WAS MISSING → IMPLEMENTED** | SHA-256(DER SPKI) pin of Bank B ML-KEM key verified in `create_transfer` before encryption; wrong/missing pin fail closed; valid pin passes |
| 8 | Authentication | PASS w/ hardening | HMAC tokens 12 h; expired/tampered → 401; 5 fails/IP/min → 429 + logged |
| 9 | Authorization | PASS | role matrix 401/403 tested incl. unauthorized receiver |
| 10 | Dev credentials / fallback secret | **HARDENED** | `BANKLINK_ENV=staging\|production` refuses startup without env token secret + PINs; dev fallback prints warning |
| 11 | HTTPS/TLS enforcement | **STAGING: PASS / app-only: PARTIAL** | nginx TLS 1.3-only + redirect + HSTS; app alone still deployment-dependent (honest label) |
| 12 | Persistent audit logs | **WAS MISSING → IMPLEMENTED** | `BANKLINK_AUDIT_LOG_PATH` JSONL (id/ts/source/category/operation/auth result/decision/reason/tx id), no secrets; staging compose mounts `./logs` |
| 13 | External tester activity recording | PASS | requests marked `X-BankLink-Tester: 1` recorded with source IP + operation in `/api/state` (unmarked traffic never labelled tester) |
| 14 | External Security Tester tool | PASS | `external_tester/banklink_tester.py`: allowlist + authorization gate, TLS identity, auth/authz/session/input/SPKI/flow/duplicate checks (no tamper-lab calls) |
| 15 | Docker/Nginx staging | EXISTING→hardened | compose: strict env, audit volume, app port unpublished, TLS 1.3-only nginx |
| 16 | Defence dashboard (Monitor) | EXISTING→expanded | A–F sections from real records only; SPKI row now implemented+retest-at-staging |
| 17 | Test suite inventory | 32 tests in `tests/banklink_crypto/test_protocol.py` | Run `python -m pytest tests -q` in an env with `requirements-test.txt` installed to record the live summary |
| 18 | Remaining gaps | OPEN | TLS-by-app enforcement; persistent log *retention/search* beyond JSONL append; single-process key custody; metadata exposure; genuine external assessment requires team infrastructure + authorization (not performed) |

Nothing is claimed "unhackable" or 100% secure. External testing has **not**
been performed against any public/target host; the tester package and staging
kit are prepared for the team's authorized deployment.
