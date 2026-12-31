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


def test_signin_first_no_dashboard_before_login():
    """Access rule (owner-requested): an anonymous visitor sees only the
    sign-in page. Dashboard pages redirect to sign-in until login, and
    after login a role can only ever reach its own dashboard."""
    client = TestClient(app)
    landing = client.get("/")
    assert landing.status_code == 200
    assert 'id="username"' in landing.text and 'id="pin"' in landing.text
    assert 'id="role"' in landing.text
    assert "Send a file to Bank B" not in landing.text  # no dashboard content
    for path in ("/bank-a", "/bank-b", "/monitor"):
        res = client.get(path, follow_redirects=False)
        assert res.status_code == 302 and res.headers["location"] == "/", path
    assert client.get("/api/session").status_code == 401
    _hdr(client, "bank-a")  # login also sets the browser cookie
    assert client.get("/api/session").json()["role"] == "bank-a"
    assert client.get("/bank-a").status_code == 200
    own = client.get("/", follow_redirects=False)
    assert own.status_code == 302 and own.headers["location"] == "/bank-a"
    for path in ("/bank-b", "/monitor"):
        res = client.get(path, follow_redirects=False)
        assert res.status_code == 302 and res.headers["location"] == "/bank-a", path
    # Logout (cookie auth) closes access again.
    assert client.post("/api/logout").status_code == 200
    assert client.get("/bank-a", follow_redirects=False).status_code == 302
    assert client.get("/api/session").status_code == 401


def test_internal_hacking_and_tamper_surfaces_removed():
    """Security testing is external only: there is no in-app Hacker Lab,
    Tamper Lab, network-capture feed, or attack simulator — page or API."""
    client = TestClient(app)
    for path in ("/hacker", "/attack"):
        assert client.get(path, follow_redirects=False).status_code == 404, path
    assert client.post("/api/attack/mitm").status_code == 404
    assert client.post("/api/tamper/flip_ciphertext").status_code == 404
    assert client.get("/api/network/capture").status_code == 404
    _run_flow(client)
    assert client.post("/api/attack/sniff").status_code == 404
    assert client.post("/api/tamper/replay").status_code == 404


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
    _hdr(client, "bank-a")
    a = client.get("/bank-a").text
    assert "Send a file to Bank B" in a
    assert "loginOverlay" not in a and 'id="loginPin"' not in a
    assert "Incoming requests" not in a
    assert "verdictBanner" not in a
    client = TestClient(app)
    _hdr(client, "bank-b")
    b = client.get("/bank-b").text
    assert "Files from Bank A" in b
    assert "loginOverlay" not in b and 'id="loginPin"' not in b
    assert "Paste your file content here" not in b
    assert "verdictBanner" not in b
    client = TestClient(app)
    _hdr(client, "monitor")
    m = client.get("/monitor").text
    assert "Security Monitor" in m
    assert "Attack verdict" in m
    assert "verdictBanner" in m and "attackLog" in m and "vizPacket" in m
    assert "Paste your file content here" not in m
    assert "/hacker" not in m and "Hacker Lab" not in m and "Tamper Lab" not in m


def test_dashboards_have_no_embedded_login_form_or_bl_mark():
    """Dashboards are only served after sign-in (server-side gate), so they
    carry no login form of their own; and no page uses the old unexplained
    'BL' monogram."""
    client = TestClient(app)
    assert '<div class="logo">BL</div>' not in client.get("/").text
    for role, path in (("bank-a", "/bank-a"), ("bank-b", "/bank-b"),
                       ("monitor", "/monitor")):
        c = TestClient(app)
        _hdr(c, role)
        page = c.get(path).text
        assert 'id="loginPin"' not in page and 'id="loginUser"' not in page, path
        assert 'id="loginId"' not in page, path
        assert '<div class="logo">BL</div>' not in page, path
        assert "locked to" not in page, path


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


def test_no_internal_security_testing_anywhere_in_ui():
    """Security testing is external only: no page links to or mentions an
    in-app Hacker Lab / Tamper Lab / attack simulator."""
    client = TestClient(app)
    pages = [client.get("/").text]
    for role, path in (("bank-a", "/bank-a"), ("bank-b", "/bank-b"),
                       ("monitor", "/monitor")):
        c = TestClient(app)
        _hdr(c, role)
        pages.append(c.get(path).text)
    for page in pages:
        assert 'href="/hacker"' not in page
        assert "/hacker" not in page
        assert "Hacker Lab" not in page and "Tamper Lab" not in page
        assert "Attack Simulation" not in page


def test_external_tester_activity_recorded_in_state():
    """Only requests marked X-BankLink-Tester: 1 (the standalone External
    Security Tester) are recorded as tester activity, with their real
    source. Ordinary bank traffic is never labelled as tester activity,
    and there are no in-app attack/tamper/capture endpoints to abuse."""
    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    req = client.post("/api/request", json={}, headers=ha).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]},
                        headers=hb).json()
    client.post("/api/transfer", json={
        "offer_id": offer["offer_id"], "document_text": json.dumps(DOC),
        "filename": "reconciliation.json"}, headers=ha)
    st0 = client.get("/api/state", headers=ha).json()
    assert st0["external_testing"]["tester_requests"] == 0
    TH = {"X-BankLink-Tester": "1"}
    assert client.get("/api/probe", headers=TH).status_code == 200
    assert client.get("/api/health", headers=TH).status_code == 200
    # Unmarked bank traffic must not be recorded as tester activity.
    assert client.post("/api/request", json={}, headers=ha).status_code == 200
    st = client.get("/api/state", headers=ha).json()
    ext = st["external_testing"]
    assert ext["tester_requests"] == 2, ext
    assert ext["tester_sources"], ext
    assert ext["tester_last_seen"]
    actions = {a["action"] for a in ext["tester_actions"]}
    assert actions == {"GET /api/probe", "GET /api/health"}


def test_monitor_has_external_security_testing_dashboard():
    client = TestClient(app)
    _hdr(client, "monitor")
    m = client.get("/monitor").text
    for marker in ("External Security Testing", "extStatus", "extEvents",
                   "extResults", "extEvidence", "extReport",
                   "external_testing", "SPKI pinning"):
        assert marker in m, marker
    assert "Hacker Lab" not in m and "Tamper Lab" not in m


def test_bank_b_spki_pinning_in_transfer_path():
    """Real SPKI pinning in the transfer path: the directory publishes the
    SHA-256 DER-SPKI pin of Bank B's ML-KEM key, and a mismatched EXPECTED
    pin makes create_transfer fail closed with spki_pin_mismatch before
    encrypting. (Wrong/missing-pin scenarios are exercised by the External
    Security Tester at staging, not by any in-app lab.)"""
    import re

    from backend.crypto import spki_sha256_pin

    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    directory = client.get("/api/directory", headers=ha).json()
    bb = [b for b in directory["banks"] if b["institution_id"] == "bank-b"][0]
    pin = bb["ml_kem"]["spki_sha256_pin"]
    assert re.fullmatch(r"[0-9a-f]{64}", pin)
    assert pin == spki_sha256_pin(service.bank_b.mlkem_pub)

    saved = service.bank_b_mlkem_expected_pin
    try:
        service.bank_b_mlkem_expected_pin = "00" * 32
        req = client.post("/api/request", json={}, headers=ha).json()
        offer = client.post("/api/offer", json={"request_id": req["request_id"]},
                            headers=hb).json()
        tr = client.post("/api/transfer", json={
            "offer_id": offer["offer_id"], "document_text": json.dumps(DOC),
            "filename": "reconciliation.json"}, headers=ha)
        assert tr.status_code == 400, tr.text
        assert tr.json()["detail"]["code"] == "spki_pin_mismatch"
    finally:
        service.bank_b_mlkem_expected_pin = saved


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


def test_signin_page_has_editable_username_and_pin():
    """The sign-in page username is a normal editable field (prefilled with
    the selected account's username, changeable per account); PIN is a
    password field. Dashboards themselves have no login form (see the
    sign-in-gating tests)."""
    client = TestClient(app)
    page = client.get("/").text
    assert 'id="username"' in page and 'value="bank-a"' in page
    assert 'readonly' not in page.split('id="username"')[1].split('>')[0]
    assert 'id="pin"' in page
    assert 'id="role"' in page
    for role in ("bank-a", "bank-b", "monitor"):
        assert f'value="{role}"' in page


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


def test_first_page_is_signin_not_a_dashboard_chooser():
    """Workflow (owner-requested): the first page is the sign-in page —
    pick your account, enter username + PIN, and you land only on that
    account's dashboard. No dashboard content or 'Open' cards here."""
    client = TestClient(app)
    for path in ("/", "/login"):
        page = client.get(path).text
        assert 'id="username"' in page and 'id="pin"' in page
        assert "Sign in" in page
        assert "Send a file to Bank B" not in page
        assert "Files from Bank A" not in page
        assert 'href="/bank-a"' not in page  # no open-dashboard cards


def test_design_system_shared_css_and_sidebar():
    """Design contract: one shared stylesheet (banking palette, no
    decorative gradients) linked by the sign-in page and every dashboard;
    dashboard sidebars list only Monitor/Bank A/Bank B, mark the current
    page, and contain no links to removed internal labs."""
    client = TestClient(app)
    css = client.get("/assets/app.css")
    assert css.status_code == 200
    body = css.text
    for token in ("#F3F5F7", "#193B52", "#315F78", "#287A55", "#B54747",
                  "#DCE2E7", "prefers-reduced-motion"):
        assert token in body, token
    assert "linear-gradient" not in body and "radial-gradient" not in body
    landing = client.get("/").text
    assert 'href="/assets/app.css"' in landing
    assert "linear-gradient" not in landing and "radial-gradient" not in landing
    for role, path in (("bank-a", "/bank-a"), ("bank-b", "/bank-b"),
                       ("monitor", "/monitor")):
        c = TestClient(app)
        _hdr(c, role)
        page = c.get(path).text
        assert 'href="/assets/app.css"' in page, path
        assert "linear-gradient" not in page and "radial-gradient" not in page, path
        for link in ('href="/monitor"', 'href="/bank-a"', 'href="/bank-b"'):
            assert link in page, (path, link)
        assert "/hacker" not in page, path
        assert 'class="active"' in page, path


def test_status_badge_says_server_connected_not_live_peer():
    """Regression (owner report): the badge read 'LIVE — connected' after
    any successful server poll, implying the other bank was online when
    only this browser had opened its own dashboard. The badge must say it
    is the SERVER connection, nothing more."""
    client = TestClient(app)
    pages = [client.get("/").text]
    for role, path in (("bank-a", "/bank-a"), ("bank-b", "/bank-b"),
                       ("monitor", "/monitor")):
        c = TestClient(app)
        _hdr(c, role)
        pages.append(c.get(path).text)
    for page in pages:
        assert "LIVE — connected" not in page
        assert "Reconnecting…" not in page
    for page in pages[1:]:
        assert "Server connected" in page
        assert "Connecting to server…" in page
        assert "Server unreachable — retrying…" in page


def test_signin_page_identifies_as_demo_and_loads_nothing_external():
    """Chrome Safe Browsing flagged the deployment as deceptive (a PIN form
    on a shared *.vercel.app subdomain looks phishing-shaped to Google's
    classifier). The sign-in page must therefore identify itself clearly
    as a synthetic demonstration, warn against real credentials, carry a
    real favicon — and no page may ever load third-party resources."""
    import re

    client = TestClient(app)
    landing = client.get("/").text
    assert "Demonstration system — synthetic data only" in landing
    assert "Never enter a real password, PIN, or card number" in landing
    assert 'rel="icon"' in landing
    assert "BankLink-PQ (demonstration system)" in landing
    pages = [landing]
    for role, path in (("bank-a", "/bank-a"), ("bank-b", "/bank-b"),
                       ("monitor", "/monitor")):
        c = TestClient(app)
        _hdr(c, role)
        pages.append(c.get(path).text)
    for page in pages:
        # No third-party loads ever; plain anchor links (e.g. to the
        # project's own public source repo) are fine and prove provenance.
        assert not re.search(r'<script[^>]+src\s*=\s*"https?://', page)
        no_canonical = re.sub(r'<link[^>]*rel="canonical"[^>]*>', '', page)
        assert not re.search(r'<link[^>]+href\s*=\s*"https?://', no_canonical)
        assert not re.search(r'<img[^>]+src\s*=\s*"https?://', page)
        assert not re.search(r'<iframe', page)


def test_signin_page_carries_provenance_signals():
    """Anti-impersonation provenance (Safe Browsing false-positive
    mitigation): the sign-in page must carry structured identity data, an
    explicit not-a-real-bank statement, a Demo PIN label, and a link to
    the public source repo; /.well-known/security.txt must be served."""
    client = TestClient(app)
    landing = client.get("/").text
    assert 'application/ld+json' in landing
    assert 'github.com/syntrix919/BankLink_PQ__' in landing
    assert 'not affiliated with any real bank' in landing
    assert '<label for="pin">Demo PIN</label>' in landing
    sec = client.get("/.well-known/security.txt")
    assert sec.status_code == 200
    assert "BankLink-PQ" in sec.text and "Expires:" in sec.text


def test_seo_and_transport_hardening_routes():
    """Robots/sitemap served (technical SEO), CSS cacheable, and HSTS is
    sent exactly when the request arrives over HTTPS (direct or proxied);
    plain local HTTP must not receive it."""
    client = TestClient(app)
    robots = client.get("/robots.txt")
    assert robots.status_code == 200 and "Disallow: /api/" in robots.text
    assert "/sitemap.xml" in robots.text
    sm = client.get("/sitemap.xml")
    assert sm.status_code == 200 and "<urlset" in sm.text and "<loc>" in sm.text
    assert "max-age=3600" in client.get("/assets/app.css").headers.get("cache-control", "")
    plain = client.get("/api/health")
    assert "strict-transport-security" not in plain.headers
    secure = client.get("/api/health", headers={"x-forwarded-proto": "https"})
    assert "max-age=31536000" in secure.headers.get("strict-transport-security", "")


def test_warning_text_meets_aa_and_file_input_labelled():
    """WCAG 2.2 AA: the warning text token must reach >=4.5:1 on white and
    on its tinted background (was 4.26:1 / 3.86:1); Bank A's file input
    must have a programmatic label."""
    def lum(hexc):
        c = [int(hexc[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

    def ratio(a, b):
        l1, l2 = sorted((lum(a), lum(b)), reverse=True)
        return (l1 + 0.05) / (l2 + 0.05)

    css = TestClient(app).get("/assets/app.css").text
    assert ratio("#8A5A12", "#FFFFFF") >= 4.5
    assert ratio("#8A5A12", "#FBF3E2") >= 4.5
    assert "--warning:#8A5A12" in css
    c = TestClient(app)
    _hdr(c, "bank-a")
    assert '<label for="fileInput">' in c.get("/bank-a").text
