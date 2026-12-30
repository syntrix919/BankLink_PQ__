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
