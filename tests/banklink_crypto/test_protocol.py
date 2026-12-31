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


@pytest.mark.parametrize("scenario", [
    "replay", "flip_ciphertext", "corrupt_signature",
    "tamper_header", "non_canonical_json", "expired",
    "bad_transaction_id", "untrusted_signer", "wrong_profile",
    "auth_tag_failure", "wrong_spki_pin", "missing_spki_pin",
])
def test_tamper_lab_blocks_every_scenario(scenario):
    client = TestClient(app)
    _run_flow(client)
    res = client.post(f"/api/tamper/{scenario}")
    assert res.status_code == 200, res.text
    assert res.json()["blocked"] is True, res.json()


def test_hacker_sniff_leaks_no_document_content():
    client = TestClient(app)
    _run_flow(client)
    res = client.post("/api/attack/sniff")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["protected"] is True
    assert body["document_leaked"] is False
    wire = body["on_the_wire"]
    assert "E-1" not in wire["ciphertext_b64_prefix"]
    assert "100.00" not in wire["ciphertext_b64_prefix"]


def test_hacker_decrypt_attempts_all_fail():
    client = TestClient(app)
    _run_flow(client)
    res = client.post("/api/attack/decrypt")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["blocked"] is True
    assert body["document_recovered"] is False
    assert body["attempts"] and all(not a["success"] for a in body["attempts"])


@pytest.mark.parametrize("scenario", ["mitm", "impersonate", "replay"])
def test_hacker_mitm_impersonate_replay_blocked(scenario):
    client = TestClient(app)
    _run_flow(client)
    res = client.post(f"/api/attack/{scenario}")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["blocked"] is True, body
    assert body["stages"] and all(s["result"] == "BLOCKED" for s in body["stages"])


def test_attack_log_and_monitor_summary_catch_the_hacker():
    client = TestClient(app)
    _run_flow(client)
    for scenario in ("sniff", "decrypt", "mitm", "impersonate", "replay"):
        assert client.post(f"/api/attack/{scenario}").status_code == 200
    state = client.get("/api/state", headers=_hdr(client, "monitor")).json()
    summary = state["attack_summary"]
    assert summary["attempts"] == 5
    assert summary["blocked"] == 5
    assert summary["leaked"] == 0
    assert summary["data_safe"] is True
    assert summary["hacker_caught"] is True
    assert [a["attack"] for a in state["attack_log"]] == [
        "replay", "impersonate", "mitm", "decrypt", "sniff"]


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


def test_network_capture_for_attacker_tool_leaks_no_content():
    client = TestClient(app)
    out = _run_flow(client)  # no login needed for the capture feed (external attacker)
    res = client.get("/api/network/capture")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["count"] == 1
    cap = body["captures"][0]
    assert cap["transfer_id"] == out["transfer"]["transfer_id"]
    assert "received_document" not in cap
    assert "E-1" not in cap["ciphertext_b64_prefix"]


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
    # Security Monitor website (judge screen), at /monitor: monitoring only
    for home in (client.get("/monitor").text,):
        assert 'href="/hacker"' in home
        assert "Security Monitor" in home
        assert "Did we catch the hacker?" in home
        assert "verdictBanner" in home and "attackLog" in home and "vizPacket" in home
        assert "Paste your file content here" not in home
        assert "Hacker Attack Simulator" not in home
    # Hacker tool website: standalone, NO login gate, capture feed + attacks only
    for path in ("/hacker", "/attack"):
        h = client.get(path)
        assert h.status_code == 200
        assert "Live network capture" in h.text
        assert "loginOverlay" not in h.text
        assert "verdictBanner" not in h.text


def test_single_process_ui_pages_and_no_second_laptop_needed():
    """One server / one browser must be enough: all roles served by one app."""
    client = TestClient(app)
    for path in ("/", "/bank-a", "/bank-b", "/attack", "/hacker", "/monitor"):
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
    hacker = client.get("/hacker").text
    assert 'id="loginPin"' not in hacker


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


def test_security_dashboard_wired_to_backend_and_linked_from_monitor():
    """The Security Testing & Attack Simulation page (/hacker) must call the
    real attack/tamper backends, and the Monitor must link to it."""
    client = TestClient(app)
    h = client.get("/hacker").text
    assert "Security Testing" in h and "Attack Simulation" in h
    assert "Live network capture" in h
    assert "/api/attack/" in h
    assert "/api/tamper/" in h and "Tamper Lab" in h
    for scenario in ("flip_ciphertext", "corrupt_signature", "tamper_header",
                     "expired", "non_canonical_json", "replay"):
        assert f"tamper('{scenario}')" in h
    m = client.get("/monitor").text
    assert 'href="/hacker"' in m


def test_external_tester_activity_recorded_in_state():
    """Public tester endpoints must record real source/activity for the
    External Security Testing dashboard (no fabricated statistics)."""
    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    req = client.post("/api/request", json={}, headers=ha).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]},
                        headers=hb).json()
    client.post("/api/transfer", json={
        "offer_id": offer["offer_id"], "document_text": json.dumps(DOC),
        "filename": "reconciliation.json"}, headers=ha)
    # Before any tester call: zero recorded.
    st0 = client.get("/api/state", headers=ha).json()
    assert st0["external_testing"]["tester_requests"] == 0
    # Real calls from this client are recorded with its source.
    assert client.post("/api/attack/sniff").status_code == 200
    assert client.post("/api/tamper/replay").status_code == 200
    assert client.get("/api/network/capture").status_code == 200
    st = client.get("/api/state", headers=ha).json()
    ext = st["external_testing"]
    assert ext["tester_requests"] == 3, ext
    assert ext["tester_sources"], ext
    assert ext["tester_last_seen"]
    actions = {a["action"] for a in ext["tester_actions"]}
    assert actions == {"attack:sniff", "tamper:replay", "network_capture"}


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
    pins fail closed and the valid pin passes; a mismatched EXPECTED pin
    makes the real create_transfer fail with spki_pin_mismatch."""
    import re

    from backend.crypto import spki_sha256_pin

    client = TestClient(app)
    ha, hb = _hdr(client, "bank-a"), _hdr(client, "bank-b")
    directory = client.get("/api/directory", headers=ha).json()
    bb = [b for b in directory["banks"] if b["institution_id"] == "bank-b"][0]
    pin = bb["ml_kem"]["spki_sha256_pin"]
    assert re.fullmatch(r"[0-9a-f]{64}", pin)
    assert pin == spki_sha256_pin(service.bank_b.mlkem_pub)

    _run_flow(client)  # transfer exists for tamper lab
    ok = client.post("/api/tamper/valid_spki_pin").json()
    assert ok["blocked"] is False and ok["pin_valid"] is True
    for scenario, code in (("wrong_spki_pin", "spki_pin_mismatch"),
                           ("missing_spki_pin", "spki_pin_missing")):
        res = client.post(f"/api/tamper/{scenario}").json()
        assert res["blocked"] is True and res["code"] == code, res

    # Real transfer path: corrupt the expected pin -> transfer rejected.
    service.bank_b_mlkem_expected_pin = "00" * 32
    req = client.post("/api/request", json={}, headers=ha).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]},
                        headers=hb).json()
    tr = client.post("/api/transfer", json={
        "offer_id": offer["offer_id"], "document_text": json.dumps(DOC),
        "filename": "reconciliation.json"}, headers=ha)
    assert tr.status_code == 400, tr.text
    assert tr.json()["detail"]["code"] == "spki_pin_mismatch"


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


def test_chooser_page_no_login_form_dashboards_link_back():
    """Workflow (owner-requested): the first page must NOT ask for login.
    / and /login are a pure chooser (Bank A/Bank B/Monitor Open buttons, no
    username/PIN form, no Sign-in button); signing in happens on the
    dashboard itself, and each dashboard links back to the chooser."""
    client = TestClient(app)
    for path in ("/", "/login"):
        page = client.get(path).text
        assert 'id="loginUser"' not in page and 'id="loginPin"' not in page
        assert "Sign in</button>" not in page
        for dash in ("/bank-a", "/bank-b", "/monitor"):
            assert f'href="{dash}"' in page
    for path in ("/bank-a", "/bank-b", "/monitor"):
        page = client.get(path).text
        assert 'href="/login"' in page, path
        assert 'id="loginUser"' in page and 'id="loginPin"' in page, path


def test_design_system_shared_css_and_sidebar():
    """Redesign contract: one shared stylesheet (banking palette, no
    decorative gradients), linked by every page, with a sidebar whose
    entries follow the real routes and mark the current page."""
    client = TestClient(app)
    css = client.get("/assets/app.css")
    assert css.status_code == 200
    body = css.text
    for token in ("#F3F5F7", "#193B52", "#315F78", "#287A55", "#B54747",
                  "#DCE2E7", "prefers-reduced-motion"):
        assert token in body, token
    assert "linear-gradient" not in body and "radial-gradient" not in body
    for path in ("/", "/bank-a", "/bank-b", "/monitor", "/hacker"):
        page = client.get(path).text
        assert 'href="/assets/app.css"' in page, path
        assert "linear-gradient" not in page and "radial-gradient" not in page, path
        for link in ('href="/monitor"', 'href="/bank-a"', 'href="/bank-b"',
                     'href="/hacker"', 'href="/hacker#hackerLab"',
                     'href="/hacker#tamperLab"'):
            assert link in page, (path, link)
        assert 'class="active"' in page, path
