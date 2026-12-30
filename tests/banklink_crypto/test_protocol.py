"""End-to-end protocol tests for BankLink-PQ (in-memory service + HTTP API)."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from backend.crypto import probe_profile
from backend.main import app, service

DOC = {
    "document_type": "reconciliation_json",
    "entries": [{"entry_id": "E-1", "amount": "100.00", "status": "matched"}],
}


@pytest.fixture(autouse=True)
def _fresh():
    service.reset()
    yield
    service.reset()


def test_probe_exact_profile_ready():
    result = probe_profile()
    assert result["exact_profile_ready"] is True, result


def _run_flow(client: TestClient) -> dict:
    req = client.post("/api/request", json={
        "purpose": "reconciliation-exchange",
        "document_type": "reconciliation_json",
        "filename": "reconciliation.json",
    }).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]}).json()
    transfer = client.post("/api/transfer", json={
        "offer_id": offer["offer_id"],
        "document_text": json.dumps(DOC),
        "filename": "reconciliation.json",
    }).json()
    return {"request": req, "offer": offer, "transfer": transfer}


def test_full_flow_request_offer_transfer_receipt():
    client = TestClient(app)
    out = _run_flow(client)
    transfer = out["transfer"]
    assert transfer["status"] == "received"
    assert transfer["received_document"] == DOC
    assert transfer["receipt"]["status"] == "received"
    assert transfer["receipt"]["issuer"] == "bank-b"
    # Wire envelope must not contain the plaintext marker.
    assert "E-1" not in transfer["envelope"]["ciphertext_b64"]


def test_offer_is_one_use():
    client = TestClient(app)
    req = client.post("/api/request", json={}).json()
    offer = client.post("/api/offer", json={"request_id": req["request_id"]}).json()
    body = {"offer_id": offer["offer_id"], "document_text": json.dumps(DOC),
            "filename": "reconciliation.json"}
    assert client.post("/api/transfer", json=body).status_code == 200
    second = client.post("/api/transfer", json=body)
    assert second.status_code == 400
    assert second.json()["detail"]["code"] == "offer_used"


def test_health_and_state_endpoints():
    client = TestClient(app)
    assert client.get("/api/health").json()["status"] == "ok"
    assert client.get("/api/probe").json()["exact_profile_ready"] is True
    state = client.get("/api/state").json()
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
    # Sensitive markers must not appear anywhere in what crossed the wire.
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
    state = client.get("/api/state").json()
    summary = state["attack_summary"]
    assert summary["attempts"] == 5
    assert summary["blocked"] == 5
    assert summary["leaked"] == 0
    assert summary["data_safe"] is True
    assert summary["hacker_caught"] is True
    assert [a["attack"] for a in state["attack_log"]] == [
        "replay", "impersonate", "mitm", "decrypt", "sniff"]


def test_three_laptop_pages_logins_and_monitor_exist():
    client = TestClient(app)
    # Judge screen (security monitor) + Laptop 3 page
    monitor_page = client.get("/monitor")
    assert monitor_page.status_code == 200
    assert "Security Monitor" in monitor_page.text
    attack_page = client.get("/attack")
    assert attack_page.status_code == 200
    for marker in ("Security Monitor", "Did we catch the hacker?",
                   "Hacker Attack Simulator", "verdictBanner", "attackLog"):
        assert marker in attack_page.text, marker
    # Bank login gates on Laptop 1 / Laptop 2 pages
    for path, pin in (("/bank-a", "1111"), ("/bank-b", "2222")):
        page = client.get(path)
        assert page.status_code == 200
        assert "loginOverlay" in page.text
        assert pin in page.text
    assert "Paste your file content here" in client.get("/bank-a").text


def test_single_process_ui_pages_and_no_second_laptop_needed():
    """One server / one browser must be enough: all roles served by one app."""
    client = TestClient(app)
    for path in ("/", "/bank-a", "/bank-b", "/attack", "/monitor"):
        res = client.get(path)
        assert res.status_code == 200, path
        assert "BankLink-PQ" in res.text
    html = client.get("/").text
    # Role tabs let one person play Bank A, Bank B and Observer on one screen.
    for marker in ("Bank A — Sender", "Bank B — Receiver", "Observer", "Hacker Attack Simulator"):
        assert marker in html, marker
