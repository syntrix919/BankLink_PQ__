"""End-to-end protocol + auth/security tests for BankLink-PQ."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import backend.main as _main
from backend.crypto import probe_profile
from backend.main import app, service

DOC = {
    "document_type": "reconciliation_json",
    "entries": [{"entry_id": "E-1", "amount": "100.00", "status": "matched"}],
}
PINS = {"bank-a": "1111", "bank-b": "2222", "monitor": "7777"}


@pytest.fixture(autouse=True)
def _fresh():
    service.reset()
    _main.REVOKED.clear()
    _main.LOGIN_FAILURES.clear()
    _main.RATE_BUCKETS.clear()
    yield
    service.reset()
    _main.REVOKED.clear()
    _main.LOGIN_FAILURES.clear()
    _main.RATE_BUCKETS.clear()


def _hdr(client: TestClient, role: str) -> dict:
    res = client.post("/api/login", json={"role": role, "username": role, "pin": PINS[role]})
    assert res.status_code == 200, res.text
    return {"X-Session-Token": res.json()["token"]}


def test_probe_exact_profile_ready():
    result = probe_profile()
    assert result["exact_profile_ready"] is True, result
    assert "cryptography_version" not in result  # no version fingerprinting


def _run_flow(client: TestClient) -> dict:
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    req = client.post("/api/request", json={
        "purpose": "reconciliation-exchange",
        "document_type": "reconciliation_json",
        "filename": "reconciliation.json",
    }, headers=ha).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]}, headers=hb).json()
    transfer = client.post("/api/transfer", json={
        "offer_id": offer["offer_id"],
        "document_text": json.dumps(DOC),
        "filename": "reconciliation.json",
    }, headers=ha).json()
    return {"request": req, "offer": offer, "transfer": transfer}


def test_full_flow_request_offer_transfer_receipt():
    client = TestClient(app)
    out = _run_flow(client)
    transfer = out["transfer"]
    assert transfer["status"] == "received"
    assert transfer["received_document"] == DOC
    assert transfer["receipt"]["status"] == "received"
    assert transfer["receipt"]["issuer"] == "bank-b"
    assert "E-1" not in transfer["envelope"]["ciphertext_b64"]


def test_offer_is_one_use():
    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    req = client.post("/api/request", json={}, headers=ha).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]}, headers=hb).json()
    body = {"offer_id": offer["offer_id"], "document_text": json.dumps(DOC),
            "filename": "reconciliation.json"}
    assert client.post("/api/transfer", json=body, headers=ha).status_code == 200
    second = client.post("/api/transfer", json=body, headers=ha)
    assert second.status_code == 400
    assert second.json()["detail"]["code"] == "offer_used"


def test_health_and_state_endpoints():
    client = TestClient(app)
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/probe").json()["exact_profile_ready"] is True
    state = client.get("/api/state", headers=_hdr(client, "monitor")).json()
    assert {b["institution_id"] for b in state["banks"]} == {"bank-a", "bank-b"}
    for bank in state["banks"]:
        assert bank["ml_kem"]["public_key_len"] == 1568
        assert bank["ml_dsa"]["public_key_len"] == 2592


def test_hacking_system_removed():
    """The in-built hacking/simulation system was removed by owner decision:
    no /hacker page, no attack/tamper/capture endpoints (all 404). Security
    testing is done genuinely by the standalone External Security Tester."""
    client = TestClient(app)
    assert client.get("/hacker").status_code == 404
    assert client.get("/attack").status_code == 404
    assert client.get("/api/network/capture").status_code == 404
    assert client.post("/api/attack/sniff").status_code == 404
    assert client.post("/api/tamper/replay").status_code == 404


def test_receiver_pipeline_rejects_tampered_envelopes():
    """Crypto regression without any lab UI: Bank B's real receiver pipeline
    (_bank_b_verify_decrypt) rejects modified payloads/headers, invalid and
    untrusted signatures, bad transaction ids, wrong profile, and corrupted
    ciphertext even when re-signed (AES-GCM tag)."""
    import copy as _copy

    from backend.crypto import InstitutionKeys, b64d, b64e
    from backend.service import ProtocolError

    client = TestClient(app)
    out = _run_flow(client)
    tid = out["transfer"]["transfer_id"]
    env = _copy.deepcopy(service.transfers[tid]["envelope"])
    with service.lock:
        assert service._bank_b_verify_decrypt(_copy.deepcopy(env)) == DOC

    def expect_reject(mutated, code):
        with service.lock:
            try:
                service._bank_b_verify_decrypt(mutated)
            except ProtocolError as exc:
                assert exc.code == code, exc.code
                return
        raise AssertionError(f"tampered envelope accepted, expected {code}")

    def fresh():
        return _copy.deepcopy(env)

    e = fresh(); raw = bytearray(b64d(e["ciphertext_b64"])); raw[0] ^= 0xFF
    e["ciphertext_b64"] = b64e(bytes(raw)); expect_reject(e, "bad_signature")
    e = fresh(); e["signature_b64"] = b64e(b"\x00" * 64); expect_reject(e, "bad_signature")
    e = fresh(); e["header"]["purpose"] = "tampered"; expect_reject(e, "bad_signature")
    e = fresh(); e["header"]["transfer_id"] = "tx-" + "0" * 16; expect_reject(e, "bad_signature")
    e = fresh(); e["header"]["profile"] = "BLPQ-bogus"; expect_reject(e, "bad_signature")
    e = fresh()
    e["signature_b64"] = InstitutionKeys("attacker", "evil").sign(
        {k: v for k, v in e.items() if k != "signature_b64"})
    expect_reject(e, "bad_signature")
    # Re-signed corruption: signature passes, AES-GCM tag must reject.
    e = fresh(); raw = bytearray(b64d(e["ciphertext_b64"])); raw[0] ^= 0xFF
    e["ciphertext_b64"] = b64e(bytes(raw))
    e["signature_b64"] = service.bank_a.sign(
        {k: v for k, v in e.items() if k != "signature_b64"})
    expect_reject(e, "decrypt_failed")


def test_auth_required_and_roles_enforced():
    client = TestClient(app)
    # No token anywhere -> 401
    assert client.get("/api/state").status_code == 401
    assert client.post("/api/request", json={}).status_code == 401
    assert client.post("/api/reset").status_code == 401
    # Wrong PIN -> 401 invalid_pin
    bad = client.post("/api/login", json={"role": "bank-a", "pin": "0000"})
    assert bad.status_code == 401
    assert bad.json()["detail"]["code"] == "invalid_pin"
    # Wrong role -> 403 (Bank B token cannot send requests; attacker cannot reset)
    assert client.post("/api/request", json={}, headers=_hdr(client, "bank-b")).status_code == 403
    assert client.post("/api/reset", headers=_hdr(client, "bank-a")).status_code == 403
    # Monitor can reset
    assert client.post("/api/reset", headers=_hdr(client, "monitor")).status_code == 200


def test_token_survives_server_restart_stateless():
    """Regression: tokens are HMAC-signed/stateless, so a login issued by one
    serverless instance (or before a restart) stays valid on any other —
    this was the 'password vanishing / kicked back to login' bug on Vercel."""
    client = TestClient(app)
    hdr = _hdr(client, "bank-a")
    assert client.get("/api/state", headers=hdr).status_code == 200
    # Simulate a brand-new server instance: wipe all in-memory auth state.
    _main.REVOKED.clear()
    _main.LOGIN_FAILURES.clear()
    assert client.get("/api/state", headers=hdr).status_code == 200
    # Logout revokes, and a tampered token is rejected.
    assert client.post("/api/logout", headers=hdr).status_code == 200
    assert client.get("/api/state", headers=hdr).status_code == 401
    _main.REVOKED.clear()
    tampered = hdr["X-Session-Token"][:-3] + "xyz"
    assert client.get("/api/state", headers={"X-Session-Token": tampered}).status_code == 401


def test_login_rate_limit_after_5_failures():
    client = TestClient(app)
    for _ in range(5):
        res = client.post("/api/login", json={"role": "bank-a", "pin": "99999"})
        assert res.status_code == 401
    # 6th attempt is refused even with the correct PIN
    res = client.post("/api/login", json={"role": "bank-a", "pin": PINS["bank-a"]})
    assert res.status_code == 429
    assert res.json()["detail"]["code"] == "rate_limited"


def test_security_headers_present():
    client = TestClient(app)
    res = client.get("/")
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert "default-src 'self'" in res.headers.get("content-security-policy", "")
    api_res = client.get("/api/health")
    assert api_res.headers.get("cache-control") == "no-store"


def test_oversized_document_and_filename_sanitization():
    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    req = client.post("/api/request", json={"filename": "../../etc/passwd"}, headers=ha).json()
    assert req["filename"] == "passwd"
    offer = client.post("/api/offer", json={"request_id": req["request_id"]}, headers=hb).json()
    big = client.post("/api/transfer", json={
        "offer_id": offer["offer_id"], "document_text": "x" * 300_000,
        "filename": "big.json"}, headers=ha)
    assert big.status_code == 413
    assert big.json()["detail"]["code"] == "payload_too_large"


def test_separate_websites_each_contain_only_their_own_ui():
    client = TestClient(app)
    # Bank A website: sender only — no receiver inbox, no hacker, no monitor
    a = client.get("/bank-a").text
    assert "Send a file to Bank B" in a
    assert "loginOverlay" in a
    assert "Incoming requests" not in a
    assert "Hacker Attack Simulator" not in a
    assert "verdictBanner" not in a
    # Bank B website: receiver only — no sender compose box, no hacker/monitor
    b = client.get("/bank-b").text
    assert "Files from Bank A" in b
    assert "loginOverlay" in b
    assert "Paste your file content here" not in b
    assert "Hacker Attack Simulator" not in b
    assert "verdictBanner" not in b
    # Security Monitor website (judge screen): monitoring only, at /monitor
    home = client.get("/monitor").text
    assert "Security Monitor" in home
    assert "Live transfer monitoring" in home
    assert "vizPacket" in home
    assert "verdictBanner" not in home and "attackLog" not in home
    assert "Paste your file content here" not in home
    assert "Hacker Attack Simulator" not in home
    # ONE unified login page at / and /login, linking to all dashboards
    for lp in (client.get("/").text, client.get("/login").text):
        assert 'id="loginUser"' in lp and 'id="loginPin"' in lp
        assert 'href="/bank-a"' in lp and 'href="/bank-b"' in lp and 'href="/monitor"' in lp
    # No in-built hacking system anymore: /hacker and /attack are gone (404).
    for path in ("/hacker", "/attack"):
        assert client.get(path).status_code == 404, path


def test_single_process_ui_pages_and_no_second_laptop_needed():
    """One server / one browser must be enough: all roles served by one app."""
    client = TestClient(app)
    for path in ("/", "/bank-a", "/bank-b", "/monitor"):
        res = client.get(path)
        assert res.status_code == 200, path
    assert "BankLink-PQ" in client.get("/").text
    assert "Observer" not in client.get("/").text  # overview role removed entirely


def test_login_pages_have_no_readonly_role_input_to_type_into():
    """Regression: the old readonly Role input looked editable but rejected
    typing (users tried to type monitor/bank-a/bank-b/hacker). Each website
    is locked to one role; the hacker tool has no login at all."""
    client = TestClient(app)
    for path in ("/bank-a", "/bank-b", "/monitor"):
        page = client.get(path).text
        assert 'id="loginId"' not in page, path
        assert "locked to" in page, path
        assert 'id="loginPin"' in page, path
    assert client.get("/hacker").status_code == 404  # hacking system removed


def test_expired_offer_is_swept_and_request_can_be_reissued():
    """Regression: expired offers stayed 'pending' forever, so Bank B's UI
    hid 'Verify & issue offer' and re-issuing failed with offer_exists —
    a permanent demo deadlock. State must sweep them to 'expired'."""
    from datetime import timedelta

    import backend.service as svc

    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    req = client.post("/api/request", json={}, headers=ha).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]},
                        headers=hb).json()

    # Time-travel past the 3-minute offer expiry (request lives 5 minutes).
    real_now = svc._now
    svc._now = lambda: real_now() + timedelta(minutes=4)
    try:
        # Transfer with the expired offer is rejected as expired...
        tr = client.post("/api/transfer", json={
            "offer_id": offer["offer_id"],
            "document_text": json.dumps(DOC),
            "filename": "reconciliation.json",
        }, headers=ha)
        assert tr.status_code == 400
        assert tr.json()["detail"]["code"] == "expired"
        # ...and Bank B can issue a fresh offer for the same request.
        reissued = client.post("/api/offer",
                               json={"request_id": req["request_id"]}, headers=hb)
        assert reissued.status_code == 200, reissued.text
        assert reissued.json()["offer_id"] != offer["offer_id"]
    finally:
        svc._now = real_now

    state = client.get("/api/state", headers=hb).json()
    statuses = {o["offer_id"]: o["status"] for o in state["offers"]}
    assert statuses[offer["offer_id"]] == "expired"
    assert statuses[reissued.json()["offer_id"]] == "pending"


def test_external_tester_activity_recorded_in_state():
    """Requests marked X-BankLink-Tester are recorded with real source/activity
    for the External Security Testing dashboard; unmarked bank traffic is NOT
    counted as tester activity (no fabricated statistics)."""
    client = TestClient(app)
    ha = _hdr(client, "bank-a")
    TH = {"X-BankLink-Tester": "1"}
    assert client.get("/api/state", headers=ha).json()["external_testing"]["tester_requests"] == 0
    assert client.get("/api/health", headers=TH).status_code == 200
    assert client.post("/api/login", json={"role": "bank-a", "username": "bank-a",
                                           "pin": "0000"}, headers=TH).status_code == 401
    assert client.get("/api/state", headers=TH).status_code == 401  # no token, still recorded first
    assert client.get("/api/health").status_code == 200  # unmarked: must NOT count
    ext = client.get("/api/state", headers=ha).json()["external_testing"]
    assert ext["tester_requests"] == 3, ext
    assert ext["tester_sources"], ext
    assert ext["tester_last_seen"]
    actions = {a["action"] for a in ext["tester_actions"]}
    assert actions == {"GET /api/health", "POST /api/login", "GET /api/state"}, actions


def test_monitor_has_external_security_testing_dashboard():
    client = TestClient(app)
    m = client.get("/monitor").text
    for marker in ("External Security Testing", "extStatus", "extEvents",
                   "extResults", "extEvidence", "extReport",
                   "external_testing", "SPKI pinning"):
        assert marker in m, marker


def test_bank_b_spki_pinning_valid_wrong_and_missing():
    """Real SPKI pinning in the transfer path: directory publishes the
    SHA-256 DER-SPKI pin of Bank B's ML-KEM key; the lab's wrong/missing
    pins fail closed in the real create_transfer path."""
    import re

    from backend.crypto import spki_sha256_pin

    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    directory = client.get("/api/directory", headers=ha).json()
    bb = [b for b in directory["banks"] if b["institution_id"] == "bank-b"][0]
    pin = bb["ml_kem"]["spki_sha256_pin"]
    assert re.fullmatch(r"[0-9a-f]{64}", pin)
    assert pin == spki_sha256_pin(service.bank_b.mlkem_pub)

    # Valid pin: the real flow succeeds.
    assert _run_flow(client)["transfer"]["status"] == "received"

    def attempt_transfer():
        req = client.post("/api/request", json={}, headers=ha).json()
        offer = client.post("/api/offer", json={"request_id": req["request_id"]},
                            headers=hb).json()
        return client.post("/api/transfer", json={
            "offer_id": offer["offer_id"], "document_text": json.dumps(DOC),
            "filename": "reconciliation.json"}, headers=ha)

    # Real transfer path: missing expected pin -> fails closed.
    service.bank_b_mlkem_expected_pin = ""
    tr = attempt_transfer()
    assert tr.status_code == 400 and tr.json()["detail"]["code"] == "spki_pin_missing", tr.text
    # Real transfer path: wrong expected pin -> fails closed.
    service.bank_b_mlkem_expected_pin = "00" * 32
    tr = attempt_transfer()
    assert tr.status_code == 400 and tr.json()["detail"]["code"] == "spki_pin_mismatch", tr.text


def test_expired_and_tampered_tokens_rejected():
    """Session hardening: correctly-signed but EXPIRED token -> 401;
    bit-flipped signature -> 401."""
    import base64
    import hashlib
    import hmac
    import time

    client = TestClient(app)
    payload = f"bank-a.{int(time.time()) - 10}.{'00' * 8}"
    sig = hmac.new(_main.TOKEN_SECRET.encode(), payload.encode(),
                   hashlib.sha256).hexdigest()
    expired = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=") + "." + sig
    assert client.get("/api/state",
                      headers={"X-Session-Token": expired}).status_code == 401
    good = _hdr(client, "bank-a")["X-Session-Token"]
    tampered = good[:-1] + ("0" if good[-1] != "0" else "1")
    assert client.get("/api/state",
                      headers={"X-Session-Token": tampered}).status_code == 401


def test_unauthorized_receiver_and_sender_roles():
    client = TestClient(app)
    ha, hb, hm = _hdr(client, "bank-a"), _hdr(client, "bank-b"), _hdr(client, "monitor")
    assert client.post("/api/offer", json={"request_id": "req-x"},
                       headers=ha).status_code == 403   # bank-a cannot offer
    assert client.post("/api/offer", json={"request_id": "req-x"},
                       headers=hm).status_code == 403   # monitor cannot offer
    assert client.post("/api/transfer", json={}, headers=hb).status_code == 403
    assert client.post("/api/reset", headers=hb).status_code == 403


def test_persistent_audit_log_survives_and_leaks_no_secrets(tmp_path, monkeypatch):
    """BANKLINK_AUDIT_LOG_PATH JSONL: structured records appended across
    service instances (restart survival), never containing PINs/tokens."""
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setenv("BANKLINK_AUDIT_LOG_PATH", str(audit_file))
    client = TestClient(app)
    client.post("/api/login", json={"role": "bank-a", "pin": "9999-wrong"})
    token = _hdr(client, "bank-a")["X-Session-Token"]
    # Simulate restart: a brand-new service instance appends to the same file.
    from backend.service import BankLinkService
    BankLinkService().security_event("Test after restart", "simulated",
                                     source="127.0.0.1", auth_result="SUCCESS")
    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) >= 3
    records = [json.loads(line) for line in lines]
    for rec in records:
        for field in ("event_id", "ts", "source", "category", "operation",
                      "auth_result", "decision", "reason", "tx_id"):
            assert field in rec, rec
    blob = audit_file.read_text(encoding="utf-8")
    assert "9999-wrong" not in blob and token not in blob and "1111" not in blob


def test_staging_tls_and_compose_hardening():
    """Staging config: TLS 1.3 only at nginx, HTTP→HTTPS redirect, strict
    env mode + persistent audit path in compose, app port unpublished."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    nginx = (root / "staging" / "nginx.conf").read_text()
    assert "ssl_protocols TLSv1.3;" in nginx
    assert "TLSv1.2" not in nginx  # approved deployment is TLS 1.3 only
    assert "return 301 https://" in nginx
    compose = (root / "staging" / "docker-compose.yml").read_text()
    assert "BANKLINK_ENV: staging" in compose
    assert "BANKLINK_AUDIT_LOG_PATH" in compose
    assert "8000:8000" not in compose  # app port must not be published
    assert '"443:443"' in compose


def test_login_requires_correct_username_when_provided():
    """Login pages send an editable Username (prefilled bank-a/bank-b/
    monitor). Correct username+PIN -> 200 with username echoed; wrong
    username (even with right PIN) -> 401; wrong username for another
    role's account -> 401."""
    client = TestClient(app)
    ok = client.post("/api/login", json={"role": "bank-a", "username": "bank-a",
                                         "pin": "1111"})
    assert ok.status_code == 200
    assert ok.json()["username"] == "bank-a"
    bad_user = client.post("/api/login", json={"role": "bank-a",
                                               "username": "monitor", "pin": "1111"})
    assert bad_user.status_code == 401
    bad_user2 = client.post("/api/login", json={"role": "bank-b",
                                                "username": "hacker", "pin": "2222"})
    assert bad_user2.status_code == 401


def test_login_pages_have_editable_username_field():
    client = TestClient(app)
    for path, user in (("/bank-a", "bank-a"), ("/bank-b", "bank-b"),
                       ("/monitor", "monitor")):
        page = client.get(path).text
        assert 'id="loginUser"' in page, path
        assert f'value="{user}"' in page, path
        assert 'id="loginUser" value="%s" readonly' % user not in page, path
        assert 'id="loginPin"' in page, path  # PIN (asterisks) stays as-is
    # Hacker tool still has no login at all.
    assert 'id="loginUser"' not in client.get("/hacker").text


def test_username_typing_variants_accepted():
    """Regression (user report): typing 'Bank A' / 'bank_a' / 'BANK-A' /
    padded ' bank-a ' at the Bank A page returned Invalid despite the right
    PIN. Normalization must accept these; a genuinely wrong name still 401."""
    client = TestClient(app)
    for variant in ("bank-a", "Bank A", "bank_a", "bank a", "BANK-A", " bank-a "):
        res = client.post("/api/login", json={"role": "bank-a",
                                              "username": variant, "pin": "1111"})
        assert res.status_code == 200, (variant, res.text)
        _main.LOGIN_FAILURES.clear()
    for variant in ("Bank B", "bank_b", "BANK B"):
        res = client.post("/api/login", json={"role": "bank-b",
                                              "username": variant, "pin": "2222"})
        assert res.status_code == 200, (variant, res.text)
    res = client.post("/api/login", json={"role": "monitor",
                                          "username": "Monitor", "pin": "7777"})
    assert res.status_code == 200, res.text
    bad = client.post("/api/login", json={"role": "bank-a",
                                          "username": "bank-c", "pin": "1111"})
    assert bad.status_code == 401


def test_one_unified_login_page_for_all_dashboards():
    """One login page at / and /login: username+PIN, derives the role from
    the username, stores the token under that role, and links to all three
    dashboards. Each dashboard links back to /login."""
    client = TestClient(app)
    for path in ("/", "/login"):
        page = client.get(path).text
        assert 'id="loginUser"' in page and 'id="loginPin"' in page
        assert "bl_token_" in page and "doLogin" in page
        for dash in ("/bank-a", "/bank-b", "/monitor"):
            assert f'href="{dash}"' in page
    for path in ("/bank-a", "/bank-b", "/monitor"):
        assert 'href="/login"' in client.get(path).text, path
    # Login API accepts the role derived from a typed username variant.
    res = client.post("/api/login", json={"role": "bank-a",
                                          "username": "Bank A", "pin": "1111"})
    assert res.status_code == 200 and res.json()["token"]
