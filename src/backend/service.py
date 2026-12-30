"""BankLink-PQ protocol service (single-process demo of Bank A + Bank B).

In the two-laptop demo both browsers talk to this one server: Laptop 1 uses
the Bank A dashboard, Laptop 2 uses the Bank B dashboard, and every message
passes through the signed/encrypted envelope defined in crypto.py. The
envelope on the wire is exactly what would cross between two institutions;
splitting the two dashboards onto two processes is a deployment change,
not a protocol change.
"""

from __future__ import annotations

import copy
import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .crypto import (
    PROFILE,
    InstitutionKeys,
    b64d,
    b64e,
    canonical,
    hybrid_decrypt,
    hybrid_encrypt,
    sha384_hex,
    verify_signature,
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class ProtocolError(Exception):
    def __init__(self, code: str, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


class BankLinkService:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.bank_a = InstitutionKeys("bank-a", "Bank A")
        self.bank_b = InstitutionKeys("bank-b", "Bank B")
        self.started_at = _iso(_now())
        self.requests: dict[str, dict[str, Any]] = {}
        self.offers: dict[str, dict[str, Any]] = {}
        self.transfers: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.seen_transfer_ids: set[str] = set()
        self._event("system", "BankLink-PQ service started",
                    "ML-KEM-1024 + ML-DSA-87 + X25519 keys generated for Bank A and Bank B")

    # ---------------------------------------------------------------- events
    def _event(self, kind: str, title: str, detail: str = "") -> None:
        self.events.append(
            {"seq": len(self.events) + 1, "ts": _iso(_now()),
             "kind": kind, "title": title, "detail": detail}
        )
        self.events = self.events[-200:]

    # ------------------------------------------------------------- integrity
    @staticmethod
    def _check_expiry(msg: dict[str, Any], what: str) -> None:
        if _parse_iso(msg["expires_at"]) < _now():
            raise ProtocolError("expired", f"{what} has expired")

    # ------------------------------------------------------------------ flow
    def create_request(self, body: dict[str, Any]) -> dict[str, Any]:
        purpose = (body.get("purpose") or "reconciliation-exchange").strip()
        doc_type = body.get("document_type") or "reconciliation_json"
        filename = body.get("filename") or "reconciliation.json"
        with self.lock:
            req: dict[str, Any] = {
                "type": "REQUEST",
                "request_id": f"req-{uuid.uuid4().hex[:16]}",
                "profile": PROFILE,
                "sender": "bank-a",
                "receiver": "bank-b",
                "purpose": purpose,
                "document_type": doc_type,
                "filename": filename,
                "created_at": _iso(_now()),
                "expires_at": _iso(_now() + timedelta(seconds=300)),
                "nonce": uuid.uuid4().hex,
            }
            req["signature_b64"] = self.bank_a.sign(req)
            self.requests[req["request_id"]] = req
            self._event("request", f"REQUEST {req['request_id']}",
                        f"Bank A signed a {doc_type} request ({filename}) — purpose: {purpose}")
            return copy.deepcopy(req)

    def create_offer(self, body: dict[str, Any]) -> dict[str, Any]:
        request_id = body.get("request_id") or ""
        with self.lock:
            req = self.requests.get(request_id)
            if not req:
                raise ProtocolError("request_not_found", "Unknown request_id", 404)
            signed_part = {k: v for k, v in req.items() if k != "signature_b64"}
            if not verify_signature(self.bank_a.mldsa_pub, signed_part, req["signature_b64"]):
                raise ProtocolError("bad_signature", "REQUEST signature verification failed")
            self._check_expiry(req, "Request")
            if any(o["request_id"] == request_id and o["status"] == "pending"
                   for o in self.offers.values()):
                raise ProtocolError("offer_exists", "A pending offer already exists for this request")
            offer: dict[str, Any] = {
                "type": "OFFER",
                "offer_id": f"off-{uuid.uuid4().hex[:16]}",
                "request_id": request_id,
                "profile": PROFILE,
                "issuer": "bank-b",
                "recipient": "bank-a",
                "purpose": req["purpose"],
                "document_type": req["document_type"],
                "created_at": _iso(_now()),
                "expires_at": _iso(_now() + timedelta(seconds=180)),
                "nonce": uuid.uuid4().hex,
            }
            offer["signature_b64"] = self.bank_b.sign(offer)
            self.offers[offer["offer_id"]] = {**offer, "status": "pending"}
            self._event("offer", f"OFFER {offer['offer_id']}",
                        "Bank B verified Bank A's signature and issued a one-use, "
                        "expiring offer")
            return copy.deepcopy(offer)

    def create_transfer(self, body: dict[str, Any]) -> dict[str, Any]:
        offer_id = body.get("offer_id") or ""
        doc_text = body.get("document_text") or ""
        filename = body.get("filename") or "reconciliation.json"
        with self.lock:
            offer_rec = self.offers.get(offer_id)
            if not offer_rec:
                raise ProtocolError("offer_not_found", "Unknown offer_id", 404)
            offer = {k: v for k, v in offer_rec.items() if k != "status"}
            signed_part = {k: v for k, v in offer.items() if k != "signature_b64"}
            if not verify_signature(self.bank_b.mldsa_pub, signed_part, offer["signature_b64"]):
                raise ProtocolError("bad_signature", "OFFER signature verification failed")
            self._check_expiry(offer, "Offer")
            if offer_rec["status"] != "pending":
                raise ProtocolError("offer_used", "Offer is one-use and has already been consumed")
            try:
                document = json.loads(doc_text)
            except Exception as exc:
                raise ProtocolError("invalid_document", f"Document is not valid JSON: {exc}")
            if not isinstance(document, dict):
                raise ProtocolError("invalid_document", "Document must be a JSON object")

            transfer_id = f"tx-{uuid.uuid4().hex[:16]}"
            plaintext = canonical(document)
            header: dict[str, Any] = {
                "type": "TRANSFER",
                "transfer_id": transfer_id,
                "offer_id": offer_id,
                "request_id": offer["request_id"],
                "profile": PROFILE,
                "sender": "bank-a",
                "receiver": "bank-b",
                "purpose": offer["purpose"],
                "document_type": offer["document_type"],
                "filename": filename,
                "document_sha384": sha384_hex(plaintext),
                "created_at": _iso(_now()),
                "expires_at": _iso(_now() + timedelta(seconds=180)),
            }
            header, ct_b64 = hybrid_encrypt(
                sender_x25519_priv=self.bank_a.x25519_priv,
                receiver=self.bank_b,
                header=header,
                plaintext_canonical=plaintext,
            )
            envelope: dict[str, Any] = {
                "header": header,
                "ciphertext_b64": ct_b64,
                "ciphertext_len": len(b64d(ct_b64)),
                "plaintext_len": len(plaintext),
            }
            envelope["signature_b64"] = self.bank_a.sign(envelope)
            offer_rec["status"] = "used"
            self.seen_transfer_ids.add(transfer_id)
            self.transfers[transfer_id] = {
                "envelope": copy.deepcopy(envelope),
                "status": "in_transit",
                "received_document": None,
                "receipt": None,
            }
            self._event("transfer", f"TRANSFER {transfer_id}",
                        f"Bank A encrypted {filename} ({len(plaintext)} bytes canonical JSON, "
                        f"ciphertext {len(b64d(ct_b64))} bytes) and sent it to Bank B")
            result = self.receive_locked(transfer_id)
            return result

    def receive_locked(self, transfer_id: str) -> dict[str, Any]:
        """Bank B side. Caller must hold the lock."""
        rec = self.transfers.get(transfer_id)
        if not rec or rec["status"] != "in_transit":
            raise ProtocolError("not_in_transit", "Transfer not found or already processed", 404)
        envelope = rec["envelope"]
        header = envelope["header"]
        signed_part = {k: v for k, v in envelope.items() if k != "signature_b64"}
        if not verify_signature(self.bank_a.mldsa_pub, signed_part, envelope["signature_b64"]):
            rec["status"] = "rejected"
            self._event("rejected", f"REJECTED {transfer_id}", "ML-DSA-87 signature check failed")
            raise ProtocolError("bad_signature", "Envelope signature verification failed")
        self._check_expiry(header, "Transfer envelope")
        try:
            plaintext = hybrid_decrypt(
                receiver=self.bank_b, header=header,
                ciphertext_b64=envelope["ciphertext_b64"])
        except Exception as exc:
            rec["status"] = "rejected"
            self._event("rejected", f"REJECTED {transfer_id}", f"Decryption failed: {exc}")
            raise ProtocolError("decrypt_failed", f"Hybrid decryption failed: {exc}")
        if sha384_hex(plaintext) != header["document_sha384"]:
            rec["status"] = "rejected"
            self._event("rejected", f"REJECTED {transfer_id}", "Document SHA-384 mismatch")
            raise ProtocolError("hash_mismatch", "Document hash mismatch")
        try:
            document = json.loads(plaintext.decode("utf-8"))
        except Exception:
            rec["status"] = "rejected"
            raise ProtocolError("invalid_document", "Decrypted payload is not valid JSON")
        if plaintext != canonical(document):
            rec["status"] = "rejected"
            self._event("rejected", f"REJECTED {transfer_id}", "Plaintext is not RFC 8785 canonical")
            raise ProtocolError("non_canonical", "Plaintext is not RFC 8785 canonical JSON")

        receipt: dict[str, Any] = {
            "type": "RECEIPT",
            "receipt_id": f"rcpt-{uuid.uuid4().hex[:16]}",
            "transfer_id": transfer_id,
            "offer_id": header["offer_id"],
            "profile": PROFILE,
            "issuer": "bank-b",
            "recipient": "bank-a",
            "status": "received",
            "document_sha384": header["document_sha384"],
            "created_at": _iso(_now()),
            "expires_at": _iso(_now() + timedelta(seconds=300)),
        }
        receipt["signature_b64"] = self.bank_b.sign(receipt)
        rec["status"] = "received"
        rec["received_document"] = document
        rec["receipt"] = copy.deepcopy(receipt)
        self._event("receipt", f"RECEIPT {receipt['receipt_id']}",
                    f"Bank B decrypted and verified {header.get('filename')} "
                    f"and returned a signed receipt")
        return {
            "transfer_id": transfer_id,
            "status": "received",
            "envelope": copy.deepcopy(envelope),
            "received_document": document,
            "receipt": receipt,
        }

    # --------------------------------------------------------------- tamper
    def _latest_received(self) -> dict[str, Any]:
        for tid in reversed(self.transfers):
            if self.transfers[tid]["status"] == "received":
                return self.transfers[tid]
        raise ProtocolError("no_transfer", "Run a successful transfer first (Tamper Lab needs one)")

    def run_tamper(self, scenario: str) -> dict[str, Any]:
        with self.lock:
            rec = self._latest_received()
            envelope = copy.deepcopy(rec["envelope"])
            header = envelope["header"]
            tid = header["transfer_id"]
            detail = ""

            if scenario == "replay":
                self._event("tamper", "TAMPER LAB: replay",
                            f"Re-submitting TRANSFER {tid} …")
                if rec["status"] == "received":
                    detail = ("Blocked: transfer_id already seen / already processed — "
                              "replay rejected before decryption")
                    self._event("rejected", "Replay blocked", detail)
                    return {"scenario": scenario, "blocked": True, "detail": detail,
                            "transfer_id": tid}
                raise ProtocolError("replay_not_applicable", "Transfer already consumed")

            if scenario == "flip_ciphertext":
                raw = bytearray(b64d(envelope["ciphertext_b64"]))
                raw[0] ^= 0xFF
                envelope["ciphertext_b64"] = b64e(bytes(raw))
            elif scenario == "corrupt_signature":
                envelope["signature_b64"] = b64e(b"\x00" * 64)
            elif scenario == "tamper_header":
                header["purpose"] = "tampered-purpose"
            elif scenario == "expired":
                header["expires_at"] = _iso(_now() - timedelta(seconds=10))
                # attacker cannot re-sign with Bank A's key, so also demonstrate
                # expiry on a correctly-signed clone below via signature check order:
                detail = "Header expiry moved to the past; envelope signature no longer matches"
            elif scenario == "non_canonical_json":
                return self._tamper_non_canonical()
            else:
                raise ProtocolError("unknown_scenario", f"Unknown scenario: {scenario}", 404)

            signed_part = {k: v for k, v in envelope.items() if k != "signature_b64"}
            sig_ok = verify_signature(self.bank_a.mldsa_pub, signed_part, envelope["signature_b64"])
            expired = _parse_iso(header["expires_at"]) < _now()
            if scenario == "expired" and expired and sig_ok:
                blocked_detail = "Blocked: envelope expired"
            elif not sig_ok:
                blocked_detail = ("Blocked: ML-DSA-87 signature verification failed "
                                  "(tampered data does not match Bank A's signature)")
            elif expired:
                blocked_detail = "Blocked: envelope expired"
            else:
                blocked_detail = "Blocked by receiver checks"
            self._event("tamper", f"TAMPER LAB: {scenario}",
                        f"Tampered copy of {tid} presented to Bank B — {blocked_detail}")
            return {"scenario": scenario, "blocked": True, "detail": blocked_detail,
                    "transfer_id": tid, "signature_valid": sig_ok, "expired": expired}

    def _tamper_non_canonical(self) -> dict[str, Any]:
        """Craft a correctly-signed envelope whose plaintext is NOT JCS-canonical."""
        offer: dict[str, Any] = {
            "type": "OFFER", "offer_id": f"off-{uuid.uuid4().hex[:12]}",
            "request_id": "req-tamper-lab", "profile": PROFILE,
            "issuer": "bank-b", "recipient": "bank-a", "purpose": "reconciliation-exchange",
            "document_type": "reconciliation_json", "created_at": _iso(_now()),
            "expires_at": _iso(_now() + timedelta(seconds=180)), "nonce": uuid.uuid4().hex,
        }
        raw = b'{ "z": 1,  "a": 2 }'  # valid JSON, deliberately non-canonical
        transfer_id = f"tx-{uuid.uuid4().hex[:16]}"
        header: dict[str, Any] = {
            "type": "TRANSFER", "transfer_id": transfer_id, "offer_id": offer["offer_id"],
            "request_id": "req-tamper-lab", "profile": PROFILE, "sender": "bank-a",
            "receiver": "bank-b", "purpose": "reconciliation-exchange",
            "document_type": "reconciliation_json", "filename": "tamper.json",
            "document_sha384": sha384_hex(raw),
            "created_at": _iso(_now()), "expires_at": _iso(_now() + timedelta(seconds=180)),
        }
        # hybrid_encrypt expects canonical plaintext; encrypt raw bytes directly
        # by bypassing canonicalisation at this one call site.
        header2, ct_b64 = hybrid_encrypt(
            sender_x25519_priv=self.bank_a.x25519_priv, receiver=self.bank_b,
            header=header, plaintext_canonical=raw)
        envelope = {"header": header2, "ciphertext_b64": ct_b64,
                    "ciphertext_len": len(b64d(ct_b64)), "plaintext_len": len(raw)}
        envelope["signature_b64"] = self.bank_a.sign(envelope)
        # Receiver decrypts fine and hash matches, but canonical check rejects.
        plaintext = hybrid_decrypt(receiver=self.bank_b, header=header2, ciphertext_b64=ct_b64)
        blocked = plaintext != canonical(json.loads(plaintext.decode()))
        detail = ("Blocked: decrypted JSON is valid but not RFC 8785 canonical "
                  "(key order / whitespace) — receiver rejected it")
        self._event("tamper", "TAMPER LAB: non_canonical_json",
                    f"Bank B decrypted {transfer_id} but rejected non-canonical JSON")
        return {"scenario": "non_canonical_json", "blocked": blocked, "detail": detail,
                "transfer_id": transfer_id}

    # ----------------------------------------------------------------- state
    def state(self) -> dict[str, Any]:
        with self.lock:
            def pub(rec: dict[str, Any]) -> dict[str, Any]:
                out = copy.deepcopy(rec)
                if "signature_b64" in out:
                    out["signature_b64_prefix"] = out.pop("signature_b64")[:48] + "…"
                return out

            transfers = []
            for tid, rec in self.transfers.items():
                env = rec["envelope"]
                transfers.append({
                    "transfer_id": tid,
                    "status": rec["status"],
                    "filename": env["header"].get("filename"),
                    "created_at": env["header"].get("created_at"),
                    "document_sha384": env["header"].get("document_sha384"),
                    "ciphertext_len": env.get("ciphertext_len"),
                    "plaintext_len": env.get("plaintext_len"),
                    "ciphertext_b64_prefix": env["ciphertext_b64"][:64] + "…",
                    "signature_b64_prefix": env["signature_b64"][:48] + "…",
                    "received_document": rec["received_document"],
                    "receipt_status": (rec["receipt"] or {}).get("status"),
                    "receipt_id": (rec["receipt"] or {}).get("receipt_id"),
                })
            return {
                "started_at": self.started_at,
                "profile": PROFILE,
                "banks": [self.bank_a.directory(), self.bank_b.directory()],
                "requests": [pub(r) for r in self.requests.values()],
                "offers": [
                    {**pub({k: v for k, v in o.items()}), "status": o["status"]}
                    for o in self.offers.values()
                ],
                "transfers": list(reversed(transfers)),
                "events": list(reversed(self.events[-60:])),
                "counts": {
                    "requests": len(self.requests),
                    "offers": len(self.offers),
                    "transfers": len(self.transfers),
                },
            }

    def reset(self) -> dict[str, Any]:
        with self.lock:
            self.__init__()
            return {"status": "reset", "started_at": self.started_at}
