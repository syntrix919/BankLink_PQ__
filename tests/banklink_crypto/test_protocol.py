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
    res = client.post("/api/login", json={"role": role, "pin": PINS[role]})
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
    # Security Monitor website (judge screen, also served at /): monitoring only
    for home in (client.get("/monitor").text, client.get("/").text):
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
