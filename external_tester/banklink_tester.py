#!/usr/bin/env python3
"""BANKLINK-PQ EXTERNAL SECURITY TESTER.

Runs controlled, non-destructive security tests from THIS machine against an
AUTHORIZED BankLink-PQ staging server and reports actual HTTP responses.
Every request this script makes is a genuine external-origin request as far
as the server is concerned (it arrives from this host's source IP and is
recorded server-side in the Monitor "External Security Testing" section).
Nothing here is simulated on the client, and nothing is labelled external
unless the server records it as such.

Safety gates (all mandatory):
  * --confirm-authorization must be passed explicitly.
  * The target hostname must be on the allowlist
    (--allow-host HOST or $BANKLINK_TESTER_ALLOWLIST, comma-separated).
  * HTTPS is required, except for loopback/private hosts with
    --allow-insecure-local (local demo only — never for real staging).
No denial-of-service, credential theft, persistence, or third-party targets.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
from urllib.parse import urlparse

RESULTS: list[dict] = []


def record(name: str, expected: str, actual: str, code, passed: bool | None,
           evidence: str = "") -> None:
    RESULTS.append({
        "test": name, "source": "EXTERNAL (this tester process)",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "expected": expected, "actual": actual, "http_code": code,
        "result": ("PASS" if passed else "FAIL" if passed is False else "NOT TESTED"),
        "evidence": evidence,
    })
    mark = {"PASS": "✓ PASS", "FAIL": "✗ FAIL", "NOT TESTED": "— NOT TESTED"}[RESULTS[-1]["result"]]
    print(f"[{mark}] {name}: expected={expected} actual={actual} http={code}")
    if evidence:
        print(f"         evidence: {evidence[:300]}")


class Client:
    def __init__(self, base: str, insecure: bool):
        self.p = urlparse(base)
        self.host = self.p.hostname or ""
        self.port = self.p.port or (443 if self.p.scheme == "https" else 80)
        self.scheme = self.p.scheme
        self.ctx = ssl.create_default_context()
        if insecure:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def request(self, method: str, path: str, body=None, headers=None, raw=None):
        hdrs = dict(headers or {})
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        if self.scheme == "https":
            conn = http.client.HTTPSConnection(self.host, self.port,
                                               context=self.ctx, timeout=15)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            payload = resp.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(payload) if payload else {}
            except Exception:
                parsed = {"raw": payload[:200]}
            return resp.status, parsed
        finally:
            conn.close()

    def tls_identity(self) -> dict:
        if self.scheme != "https":
            return {"error": "not https"}
        raw_sock = socket.create_connection((self.host, self.port), timeout=15)
        try:
            ssock = self.ctx.wrap_socket(raw_sock, server_hostname=self.host)
            cert = ssock.getpeercert()
            return {
                "tls_version": ssock.version(),
                "cipher": ssock.cipher(),
                "subject": dict(x[0] for x in cert.get("subject", [])),
                "san": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"],
                "not_after": cert.get("notAfter"),
            }
        finally:
            raw_sock.close()


def login(c: Client, role: str, pin: str, username: str | None = None):
    code, data = c.request("POST", "/api/login",
                           {"role": role, "username": username or role, "pin": pin})
    tok = data.get("token") if isinstance(data, dict) else None
    return code, tok, data


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True,
                    help="Staging base URL, e.g. https://banklink-staging.example.internal")
    ap.add_argument("--allow-host", action="append", default=[],
                    help="Allowlisted hostname (repeat). Or set BANKLINK_TESTER_ALLOWLIST.")
    ap.add_argument("--confirm-authorization", action="store_true",
                    help="Required: confirm this target is owned/authorized for testing.")
    ap.add_argument("--allow-insecure-local", action="store_true",
                    help="Allow HTTP / unverified TLS for localhost/private demo targets only.")
    ap.add_argument("--bank-a-pin", default=os.environ.get("BANKLINK_TESTER_BANK_A_PIN", "1111"))
    ap.add_argument("--bank-b-pin", default=os.environ.get("BANKLINK_TESTER_BANK_B_PIN", "2222"))
    ap.add_argument("--monitor-pin", default=os.environ.get("BANKLINK_TESTER_MONITOR_PIN", "7777"))
    ap.add_argument("--skip-flow", action="store_true",
                    help="Skip tests that need a legitimate synthetic transfer.")
    ap.add_argument("--report", default="banklink_tester_report.json")
    args = ap.parse_args()

    parsed = urlparse(args.target)
    host = (parsed.hostname or "").lower()
    allow = {h.strip().lower() for h in
             (args.allow_host + os.environ.get("BANKLINK_TESTER_ALLOWLIST", "").split(",")) if h.strip()}
    if not args.confirm_authorization:
        print("REFUSED: pass --confirm-authorization to confirm written authorization "
              "for this target.", file=sys.stderr); return 2
    if host not in allow:
        print(f"REFUSED: host '{host}' is not on the allowlist {sorted(allow)}. "
              "Add it explicitly (--allow-host / BANKLINK_TESTER_ALLOWLIST).", file=sys.stderr)
        return 2
    is_local = host in ("localhost",) or host.startswith("127.") \
        or host.startswith("192.168.") or host.startswith("10.") \
        or bool(re.match(r"172\.(1[6-9]|2\d|3[01])\.", host))
    if parsed.scheme != "https" and not (args.allow_insecure_local and is_local):
        print("REFUSED: HTTPS required for external testing "
              "(--allow-insecure-local only for localhost/private demos).", file=sys.stderr)
        return 2

    c = Client(args.target.rstrip("/"), insecure=args.allow_insecure_local)

    # 1 · TLS / server identity (real handshake; cert verified unless local-insecure)
    if parsed.scheme == "https":
        try:
            ident = c.tls_identity()
            ok = host in ident.get("san", []) or \
                ident.get("subject", {}).get("commonName") == host
            record("tls_server_identity", "valid cert for target host + TLS handshake",
                   f"TLS {ident.get('tls_version')} cipher={ident.get('cipher')} SAN={ident.get('san')}",
                   None, bool(ok), f"cert CN={ident.get('subject')}")
        except Exception as exc:
            record("tls_server_identity", "valid cert for target host", f"handshake failed: {exc}", None, False)
    else:
        record("tls_server_identity", "HTTPS", "plain HTTP (local demo only)", None, None)

    # 2 · Availability + probe
    code, data = c.request("GET", "/api/health")
    record("health_endpoint", "200", str(data), code, code == 200 and data.get("status") == "ok")
    code, data = c.request("GET", "/api/probe")
    record("crypto_probe", "exact_profile_ready=true", f"ready={data.get('exact_profile_ready')}",
           code, code == 200 and data.get("exact_profile_ready") is True,
           f"profile={data.get('profile')}")

    # 3 · Capture endpoint — this very request must be recorded server-side
    code, data = c.request("GET", "/api/network/capture")
    record("capture_feed_reachable", "200 (recorded as tester activity server-side)",
           f"count={data.get('count')}", code, code == 200)

    # 4 · Authentication controls
    code, _ = c.request("GET", "/api/state")
    record("missing_authentication", "401", "401" if code == 401 else str(code), code, code == 401)
    code, data = c.request("POST", "/api/login", {"role": "bank-a", "pin": "0000-wrong"})
    record("invalid_authentication", "401", str(data.get("detail")), code, code == 401)
    code, data = c.request("POST", "/api/login", {"role": "hacker", "pin": "1111"})
    record("invalid_role_login", "401 (no hacker role exists)", str(data.get("detail")), code, code == 401)
    code, _ = c.request("GET", "/api/state", headers={"X-Session-Token": "deadbeef.invalidsignature"})
    record("tampered/expired_session_token", "401", "401" if code == 401 else str(code), code, code == 401)
    code, _ = c.request("GET", "/api/state", headers={"X-Session-Token": "a.b"})
    record("malformed_session_token", "401", "401" if code == 401 else str(code), code, code == 401)

    # 5 · Authorization: bank-b must not create requests; monitor must not offer
    _, tok_b, _ = login(c, "bank-b", args.bank_b_pin)
    if tok_b:
        code, data = c.request("POST", "/api/request", {"purpose": "x"},
                               {"X-Session-Token": tok_b})
        record("unauthorized_sender_role", "403 (bank-b cannot send)", str(code), code, code == 403)
    else:
        record("unauthorized_sender_role", "403", "bank-b login failed (staging PIN?)", None, None)
    _, tok_m, _ = login(c, "monitor", args.monitor_pin)
    if tok_m:
        code, _ = c.request("POST", "/api/offer", {"request_id": "req-x"},
                            {"X-Session-Token": tok_m})
        record("unauthorized_receiver_role", "403 (monitor cannot offer)", str(code), code, code == 403)
    else:
        record("unauthorized_receiver_role", "403", "monitor login failed (staging PIN?)", None, None)

    # 6 · Input validation: oversized body (1,000,001 bytes > 1 MB cap)
    try:
        code, data = c.request("POST", "/api/login",
                               raw=b"x" * 1_000_001,
                               headers={"Content-Type": "application/json"})
        record("oversized_request", "413", str(code), code, code == 413)
    except Exception as exc:
        record("oversized_request", "413", f"client error: {exc}", None, False)
    code, data = c.request("POST", "/api/login", raw=b"{not json",
                           headers={"Content-Type": "application/json"})
    record("invalid_request_format", "4xx (no 500 leak)", str(code), code, 400 <= code < 500)

    # 7 · SPKI pin exposure via authenticated directory
    _, tok_a, _ = login(c, "bank-a", args.bank_a_pin)
    if tok_a:
        code, data = c.request("GET", "/api/directory", headers={"X-Session-Token": tok_a})
        pin = (((data.get("banks") or [{}, {}])[1].get("ml_kem") or {}).get("spki_sha256_pin") or "")
        record("bank_b_spki_pin_published", "64-hex SHA-256 DER SPKI pin present",
               pin[:16] + "…" if pin else "missing", code, bool(re.fullmatch(r"[0-9a-f]{64}", pin or "")))
    else:
        record("bank_b_spki_pin_published", "pin present", "bank-a login failed (staging PIN?)", None, None)

    # 8 · Synthetic legitimate flow + replay/duplicate/tamper checks
    if not args.skip_flow and tok_a and tok_b:
        ha, hb = {"X-Session-Token": tok_a}, {"X-Session-Token": tok_b}
        code, req = c.request("POST", "/api/request",
                              {"purpose": "external-tester-synthetic",
                               "document_type": "reconciliation_json",
                               "filename": "reconciliation.json"}, ha)
        code2, offer = c.request("POST", "/api/offer", {"request_id": req.get("request_id")}, hb) \
            if code == 200 else (None, {})
        doc = {"document_type": "reconciliation_json",
               "entries": [{"entry_id": "EXT-1", "amount": "1.00", "status": "matched"}]}
        code3, tr = c.request("POST", "/api/transfer",
                              {"offer_id": offer.get("offer_id"),
                               "document_text": json.dumps(doc),
                               "filename": "reconciliation.json"}, ha) if code2 == 200 else (None, {})
        record("legitimate_transaction", "200 received + receipt",
               f"status={tr.get('status')} receipt={(tr.get('receipt') or {}).get('receipt_id')}",
               code3, code3 == 200 and tr.get("status") == "received")
        if code3 == 200:
            code4, dup = c.request("POST", "/api/transfer",
                                   {"offer_id": offer.get("offer_id"),
                                    "document_text": json.dumps(doc),
                                    "filename": "reconciliation.json"}, ha)
            record("duplicate_transaction_offer_reuse", "400 offer_used",
                   str((dup.get("detail") or {}).get("code")), code4,
                   code4 == 400 and (dup.get("detail") or {}).get("code") == "offer_used")
            for scenario, name, exp in [
                ("replay", "replayed_transaction", True),
                ("wrong_spki_pin", "incorrect_bank_b_spki_pin", True),
                ("missing_spki_pin", "missing_bank_b_spki_pin", True),
                ("valid_spki_pin", "valid_bank_b_spki_pin", False),
                ("flip_ciphertext", "modified_transaction_payload", True),
                ("corrupt_signature", "invalid_ml_dsa_signature", True),
                ("auth_tag_failure", "corrupted_encrypted_payload_gcm", True),
            ]:
                scode, sdata = c.request("POST", f"/api/tamper/{scenario}")
                record(name, "REJECTED" if exp else "pin accepted",
                       str(sdata.get("detail"))[:120], scode,
                       scode == 200 and sdata.get("blocked") is exp,
                       f"component={sdata.get('component')}")
    else:
        record("legitimate_transaction_flow", "200 received + receipt",
               "skipped (--skip-flow or login failed)", None, None)

    summary = {
        "PASS": sum(r["result"] == "PASS" for r in RESULTS),
        "FAIL": sum(r["result"] == "FAIL" for r in RESULTS),
        "NOT TESTED": sum(r["result"] == "NOT TESTED" for r in RESULTS),
    }
    report = {"target": args.target, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "summary": summary, "results": RESULTS,
              "note": "Open the Monitor 'External Security Testing' section on the staging "
                      "server: these requests are recorded there with this host's real source IP."}
    with open(args.report, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"\nSummary: {summary}  Report written to {args.report}")
    print("Now open the staging Monitor → 'External Security Testing' to see these "
          "requests recorded server-side with the real source IP.")
    return 1 if summary["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
