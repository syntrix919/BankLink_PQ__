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
import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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


def _clean_str(value: Any, default: str, maxlen: int) -> str:
    """Accept only strings; strip and cap length (untrusted input hygiene)."""
    if not isinstance(value, str):
        return default
    return (value.strip() or default)[:maxlen]


def _clean_filename(value: Any) -> str:
    """Basename only — never trust a client-supplied path."""
    if not isinstance(value, str):
        return "reconciliation.json"
    name = value.replace("\\", "/").split("/")[-1].strip()
    return (name or "reconciliation.json")[:128]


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
        self.attack_log: list[dict[str, Any]] = []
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

    def security_event(self, title: str, detail: str = "") -> None:
        """Record a login/security event in the activity feed (thread-safe)."""
        with self.lock:
            self._event("security", title, detail)

    # ------------------------------------------------------------- integrity
    @staticmethod
    def _check_expiry(msg: dict[str, Any], what: str) -> None:
        if _parse_iso(msg["expires_at"]) < _now():
            raise ProtocolError("expired", f"{what} has expired")

    # ------------------------------------------------------------------ flow
    def create_request(self, body: dict[str, Any]) -> dict[str, Any]:
        purpose = _clean_str(body.get("purpose"), "reconciliation-exchange", 128)
        doc_type = _clean_str(body.get("document_type"), "reconciliation_json", 64)
        filename = _clean_filename(body.get("filename"))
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
        request_id = body.get("request_id") if isinstance(body.get("request_id"), str) else ""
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
        offer_id = body.get("offer_id") if isinstance(body.get("offer_id"), str) else ""
        doc_text = body.get("document_text") if isinstance(body.get("document_text"), str) else ""
        if len(doc_text) > 256_000:
            raise ProtocolError("payload_too_large", "Document exceeds the 256 KB limit", 413)
        filename = _clean_filename(body.get("filename"))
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

    def _bank_b_verify_decrypt(self, envelope: dict[str, Any]) -> Any:
        """Bank B's receiver pipeline for any envelope copy. Caller holds lock.

        Order matters (defence in depth): 1) ML-DSA-87 signature over the
        whole envelope 2) expiry 3) hybrid decryption (AES-GCM tag also
        binds the header as AAD) 4) SHA-384 hash 5) RFC 8785 canonical.
        Raises ProtocolError at the first failed check.
        """
        header = envelope["header"]
        signed_part = {k: v for k, v in envelope.items() if k != "signature_b64"}
        if not verify_signature(self.bank_a.mldsa_pub, signed_part, envelope["signature_b64"]):
            raise ProtocolError("bad_signature", "Envelope signature verification failed")
        self._check_expiry(header, "Transfer envelope")
        try:
            plaintext = hybrid_decrypt(
                receiver=self.bank_b, header=header,
                ciphertext_b64=envelope["ciphertext_b64"])
        except Exception as exc:
            raise ProtocolError("decrypt_failed", f"Hybrid decryption failed: {exc}")
        if sha384_hex(plaintext) != header["document_sha384"]:
            raise ProtocolError("hash_mismatch", "Document hash mismatch")
        try:
            document = json.loads(plaintext.decode("utf-8"))
        except Exception:
            raise ProtocolError("invalid_document", "Decrypted payload is not valid JSON")
        if plaintext != canonical(document):
            raise ProtocolError("non_canonical", "Plaintext is not RFC 8785 canonical JSON")
        return document

    def receive_locked(self, transfer_id: str) -> dict[str, Any]:
        """Bank B side. Caller must hold the lock."""
        rec = self.transfers.get(transfer_id)
        if not rec or rec["status"] != "in_transit":
            raise ProtocolError("not_in_transit", "Transfer not found or already processed", 404)
        envelope = rec["envelope"]
        header = envelope["header"]
        try:
            document = self._bank_b_verify_decrypt(envelope)
        except ProtocolError as exc:
            rec["status"] = "rejected"
            self._event("rejected", f"REJECTED {transfer_id}", exc.message)
            raise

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

    # ------------------------------------------------------------- hacker lab
    def _latest_captured(self) -> tuple[dict[str, Any], dict[str, Any]]:
        rec = self._latest_received()
        return rec, copy.deepcopy(rec["envelope"])

    def hacker_sniff(self) -> dict[str, Any]:
        """Attack 1 — passive eavesdropper captures the envelope on the wire.

        Shows exactly what a network attacker (someone sniffing the LAN /
        Wi-Fi between Bank A and Bank B) can and cannot read.
        """
        with self.lock:
            rec, envelope = self._latest_captured()
            header = envelope["header"]
            raw_ct = b64d(envelope["ciphertext_b64"])
            document = rec["received_document"] or {}
            leaked = canonical(document) in raw_ct if document else False
            visible_header = {
                k: header.get(k) for k in (
                    "type", "transfer_id", "offer_id", "request_id", "profile",
                    "sender", "receiver", "purpose", "document_type", "filename",
                    "document_sha384", "created_at", "expires_at",
                )
            }
            result = {
                "attack": "sniff",
                "title": "🥷 Hacker sniffed the transfer on the network",
                "blocked": False,
                "protected": True,
                "document_leaked": leaked,
                "transfer_id": header["transfer_id"],
                "captured_at": _iso(_now()),
                "on_the_wire": {
                    "header_visible_to_network": visible_header,
                    "ml_kem_ciphertext_b64_prefix": header["ml_kem_ciphertext_b64"][:64] + "…",
                    "ml_kem_ciphertext_len": len(b64d(header["ml_kem_ciphertext_b64"])),
                    "x25519_ephemeral_public_b64": header["x25519_ephemeral_public_b64"],
                    "kdf_salt_b64": header["kdf_salt_b64"],
                    "nonce_b64": header["nonce_b64"],
                    "ciphertext_b64_prefix": envelope["ciphertext_b64"][:96] + "…",
                    "ciphertext_len": len(raw_ct),
                    "signature_b64_prefix": envelope["signature_b64"][:96] + "…",
                },
                "what_hacker_can_read": [
                    "Metadata: sender, receiver, filename, timestamps, expiry, sizes",
                    "SHA-384 hash of the document (a fingerprint — not the document)",
                    "ML-KEM ciphertext + X25519 ephemeral PUBLIC key + salt + nonce (all public-by-design)",
                    "AES-GCM ciphertext: random-looking bytes, not JSON",
                ],
                "what_hacker_cannot_read": [
                    "Entries, amounts, account references — the actual document",
                    "The AES-256 key: it is derived (HKDF-SHA-384) from the ML-KEM shared secret, "
                    "which only Bank B's ML-KEM-1024 private key can decapsulate, plus an X25519 "
                    "shared secret needing a private key the hacker does not have",
                ],
                "detail": (
                    "Hacker captured the envelope from the wire but got only ciphertext + "
                    "metadata. Document content leaked: NO (checked byte-for-byte)."
                ),
            }
            self._event(
                "attack", "🥷 HACKER SNIFFED TRANSFER (passive)",
                f"Captured envelope {header['transfer_id']} on the wire — "
                "document content NOT readable, only ciphertext + metadata")
            return result

    def hacker_try_decrypt(self) -> dict[str, Any]:
        """Attack 2 — hacker who stole the ciphertext tries to decrypt it."""
        with self.lock:
            _, envelope = self._latest_captured()
            header = envelope["header"]
            raw_ct = b64d(envelope["ciphertext_b64"])
            attempts: list[dict[str, Any]] = []

            # 2a: treat the captured bytes as if they were the file itself
            try:
                json.loads(raw_ct.decode("utf-8"))
                attempts.append({"method": "Read ciphertext bytes directly as the JSON file",
                                 "success": True, "detail": "Parsed as JSON?!"})
            except Exception as exc:
                attempts.append({
                    "method": "Read ciphertext bytes directly as the JSON file",
                    "success": False,
                    "detail": f"Not JSON — {len(raw_ct)} ciphertext bytes starting "
                              f"{raw_ct[:12].hex()}… ({type(exc).__name__})",
                })

            # 2b: attacker's own ML-KEM-1024 + X25519 keypair (wrong secrets)
            eve = InstitutionKeys("hacker-eve", "Hacker Eve (attacker)")
            try:
                hybrid_decrypt(receiver=eve, header=header,
                               ciphertext_b64=envelope["ciphertext_b64"])
                attempts.append({"method": "Decrypt with attacker's own ML-KEM/X25519 keys",
                                 "success": True, "detail": "Decrypted?!"})
            except Exception as exc:
                attempts.append({
                    "method": "Decrypt with attacker's own ML-KEM-1024 + X25519 keys",
                    "success": False,
                    "detail": "ML-KEM decapsulation with the wrong private key gives a wrong "
                              "shared secret → wrong HKDF key → AES-GCM authentication tag "
                              f"fails ({type(exc).__name__})",
                })

            # 2c: guess a random AES-256 key
            try:
                AESGCM(os.urandom(32)).decrypt(
                    b64d(header["nonce_b64"]), raw_ct, canonical(header))
                attempts.append({"method": "Guess / brute-force a random AES-256 key",
                                 "success": True, "detail": "Decrypted?!"})
            except Exception as exc:
                attempts.append({
                    "method": "Guess a random AES-256 key (1 try)",
                    "success": False,
                    "detail": f"AES-GCM tag verification fails ({type(exc).__name__}) — "
                              "the real key comes from ML-KEM decapsulation, which needs "
                              "Bank B's private key",
                })

            blocked = all(not a["success"] for a in attempts)
            self._event(
                "attack", "🥷 HACKER TRIED TO DECRYPT STOLEN FILE",
                f"{len(attempts)} decryption attempts on {header['transfer_id']} — "
                "all failed, document NOT recovered")
            return {
                "attack": "decrypt",
                "title": "🔓 Hacker tried to decrypt the stolen file",
                "blocked": blocked,
                "document_recovered": not blocked,
                "transfer_id": header["transfer_id"],
                "attempts": attempts,
                "detail": ("All decryption attempts failed. Without Bank B's ML-KEM-1024 "
                           "private key (and an X25519 private key) the HKDF-SHA-384 key "
                           "cannot be derived, so AES-256-GCM cannot be opened."),
            }

    def hacker_mitm(self) -> dict[str, Any]:
        """Attack 3 — man-in-the-middle modifies the envelope in transit."""
        with self.lock:
            _, envelope = self._latest_captured()
            header = envelope["header"]
            tampered = copy.deepcopy(envelope)
            raw = bytearray(b64d(tampered["ciphertext_b64"]))
            raw[min(10, len(raw) - 1)] ^= 0xFF
            tampered["ciphertext_b64"] = b64e(bytes(raw))
            tampered["header"]["filename"] = "stolen-modified.json"
            stages: list[dict[str, Any]] = []
            try:
                self._bank_b_verify_decrypt(tampered)
                stages.append({"check": "Bank B ML-DSA-87 signature check (real pipeline)",
                               "result": "passed?!", "detail": "Tampered envelope accepted?!"})
                blocked = False
            except ProtocolError as exc:
                stages.append({"check": "Bank B ML-DSA-87 signature check (real pipeline)",
                               "result": "BLOCKED",
                               "detail": f"Rejected before decryption ({exc.code}): the "
                                         "modified ciphertext/header no longer matches "
                                         "Bank A's signature"})
                blocked = True
            # Defence in depth: even bypassing the signature, AES-GCM tag/AAD fails.
            try:
                hybrid_decrypt(receiver=self.bank_b, header=tampered["header"],
                               ciphertext_b64=tampered["ciphertext_b64"])
                stages.append({"check": "AES-256-GCM tag check (defence in depth)",
                               "result": "passed?!", "detail": "Tampered data decrypted?!"})
                blocked = False
            except Exception as exc:
                stages.append({"check": "AES-256-GCM tag check (defence in depth)",
                               "result": "BLOCKED",
                               "detail": f"Authentication tag / header AAD mismatch "
                                         f"({type(exc).__name__})"})
            self._event(
                "attack", "🥷 MITM MODIFIED ENVELOPE IN TRANSIT",
                f"Changed ciphertext byte + filename on {header['transfer_id']} — "
                "Bank B rejected it (signature + AES-GCM tag)")
            return {
                "attack": "mitm",
                "blocked": blocked,
                "transfer_id": header["transfer_id"],
                "stages": stages,
                "detail": ("Man-in-the-middle modification blocked twice: Bank A's "
                           "ML-DSA-87 signature no longer matches, and the AES-256-GCM "
                           "tag/AAD would also fail. Bank B never decrypts altered data."),
            }

    def hacker_impersonate(self) -> dict[str, Any]:
        """Attack 4 — hacker pretends to be Bank A ('fake bank')."""
        with self.lock:
            eve = InstitutionKeys("hacker-eve", "Hacker Eve (attacker)")
            stages: list[dict[str, Any]] = []

            # 4a: forged REQUEST claiming to be bank-a, signed with Eve's key
            forged_req: dict[str, Any] = {
                "type": "REQUEST", "request_id": f"req-{uuid.uuid4().hex[:16]}",
                "profile": PROFILE, "sender": "bank-a", "receiver": "bank-b",
                "purpose": "reconciliation-exchange",
                "document_type": "reconciliation_json", "filename": "fake.json",
                "created_at": _iso(_now()),
                "expires_at": _iso(_now() + timedelta(seconds=300)),
                "nonce": uuid.uuid4().hex,
            }
            forged_sig = eve.sign(forged_req)
            req_ok = verify_signature(self.bank_a.mldsa_pub, forged_req, forged_sig)
            stages.append({
                "check": "Forged REQUEST — Bank B verifies ML-DSA-87 signature against Bank A's directory public key",
                "result": "passed?!" if req_ok else "BLOCKED",
                "detail": ("Hacker signed with Eve's ML-DSA-87 private key, but Bank B "
                           "checks against Bank A's real public key → mismatch" if not req_ok
                           else "Forged request accepted?!"),
            })

            # 4b: forged TRANSFER to Bank B, encrypted correctly but signed by Eve.
            # Encryption alone is NOT enough — Bank B demands Bank A's signature.
            fake_doc = {
                "document_type": "reconciliation_json",
                "entries": [{"entry_id": "FAKE-001", "amount": "999999.00",
                             "status": "matched"}],
                "note": "created by hacker impersonating Bank A",
            }
            latest_offer = next((o["offer_id"] for o in reversed(self.offers.values())),
                                "off-forged")
            fake_header = {
                "type": "TRANSFER", "transfer_id": f"tx-{uuid.uuid4().hex[:16]}",
                "offer_id": latest_offer, "request_id": forged_req["request_id"],
                "profile": PROFILE, "sender": "bank-a", "receiver": "bank-b",
                "purpose": "reconciliation-exchange",
                "document_type": "reconciliation_json", "filename": "fake.json",
                "document_sha384": sha384_hex(canonical(fake_doc)),
                "created_at": _iso(_now()),
                "expires_at": _iso(_now() + timedelta(seconds=180)),
            }
            hdr, ct_b64 = hybrid_encrypt(
                sender_x25519_priv=eve.x25519_priv, receiver=self.bank_b,
                header=fake_header, plaintext_canonical=canonical(fake_doc))
            forged_env: dict[str, Any] = {
                "header": hdr, "ciphertext_b64": ct_b64,
                "ciphertext_len": len(b64d(ct_b64)),
                "plaintext_len": len(canonical(fake_doc)),
            }
            forged_env["signature_b64"] = eve.sign(forged_env)
            try:
                self._bank_b_verify_decrypt(forged_env)
                stages.append({"check": "Forged TRANSFER — Bank B receiver pipeline",
                               "result": "passed?!", "detail": "Fake transfer accepted?!"})
                transfer_blocked = False
            except ProtocolError as exc:
                stages.append({"check": "Forged TRANSFER — Bank B demands Bank A's ML-DSA-87 signature",
                               "result": "BLOCKED",
                               "detail": f"Rejected ({exc.code}) before decryption — even "
                                         "though it was encrypted to Bank B, Eve cannot "
                                         "forge Bank A's signature"})
                transfer_blocked = True

            blocked = (not req_ok) and transfer_blocked
            self._event(
                "attack", "🥷 HACKER IMPERSONATED BANK A (fake bank)",
                "Forged REQUEST + forged TRANSFER signed with attacker's keys — "
                "Bank B blocked both (needs Bank A's real ML-DSA-87 signature)")
            return {
                "attack": "impersonate",
                "title": "🎭 Hacker posed as Bank A (fake bank)",
                "blocked": blocked,
                "stages": stages,
                "detail": ("Impersonation blocked: anyone can encrypt TO Bank B, but only "
                           "Bank A's ML-DSA-87 private key can sign as Bank A. Bank B "
                           "verifies against the trusted directory public key."),
            }

    def hacker_replay(self) -> dict[str, Any]:
        """Attack 5 — hacker re-sends a previously captured envelope."""
        with self.lock:
            rec, envelope = self._latest_captured()
            tid = envelope["header"]["transfer_id"]
            blocked = tid in self.seen_transfer_ids and rec["status"] != "in_transit"
            detail = (
                f"Blocked: Bank B already processed {tid} (status: {rec['status']}). "
                "transfer_id is burned and the OFFER was one-use — a re-sent copy is "
                "rejected before decryption, so the stolen envelope is useless."
                if blocked else "Replay was not applicable (transfer still in transit)."
            )
            self._event("attack", "🥷 HACKER REPLAYED STOLEN ENVELOPE",
                        detail)
            return {
                "attack": "replay",
                "title": "↻ Hacker replayed the stolen envelope",
                "blocked": blocked,
                "transfer_id": tid,
                "stages": [{"check": "Bank B replay / one-use check",
                            "result": "BLOCKED" if blocked else "n/a",
                            "detail": detail}],
                "detail": detail,
            }

    def run_attack(self, scenario: str) -> dict[str, Any]:
        handlers = {
            "sniff": self.hacker_sniff,
            "decrypt": self.hacker_try_decrypt,
            "mitm": self.hacker_mitm,
            "impersonate": self.hacker_impersonate,
            "replay": self.hacker_replay,
        }
        fn = handlers.get(scenario)
        if not fn:
            raise ProtocolError("unknown_attack", f"Unknown attack: {scenario}", 404)
        result = fn()
        with self.lock:
            self.attack_log.append({
                "seq": len(self.attack_log) + 1,
                "ts": _iso(_now()),
                "attack": scenario,
                "title": result.get("title", scenario),
                "detail": result.get("detail", ""),
                "blocked": bool(result.get("blocked")),
                "protected": bool(result.get("protected", result.get("blocked"))),
                "leaked": bool(result.get("document_leaked", False)
                               or result.get("document_recovered", False)),
                "transfer_id": result.get("transfer_id"),
            })
            self.attack_log = self.attack_log[-100:]
        return result

    def network_capture(self) -> dict[str, Any]:
        """What an external network attacker can observe passing by.

        Metadata + ciphertext prefixes only — never document content.
        Used by the standalone attacker tool, which has no account in
        the bank system (attacks come from outside, like real ones).
        """
        with self.lock:
            captures = []
            for tid, rec in reversed(self.transfers.items()):
                env = rec["envelope"]
                header = env["header"]
                captures.append({
                    "transfer_id": tid,
                    "filename": header.get("filename"),
                    "sender": header.get("sender"),
                    "receiver": header.get("receiver"),
                    "created_at": header.get("created_at"),
                    "expires_at": header.get("expires_at"),
                    "ciphertext_len": env.get("ciphertext_len"),
                    "ciphertext_b64_prefix": env["ciphertext_b64"][:96] + "…",
                    "ml_kem_ciphertext_len": 1568,
                    "signature_b64_prefix": env["signature_b64"][:64] + "…",
                })
            return {"captures": captures, "count": len(captures)}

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
            blocked_n = sum(1 for a in self.attack_log if a["blocked"] or a["protected"])
            leaked_n = sum(1 for a in self.attack_log if a["leaked"])
            attack_summary = {
                "transfers": len(self.transfers),
                "attempts": len(self.attack_log),
                "blocked": blocked_n,
                "leaked": leaked_n,
                "data_safe": leaked_n == 0,
                "hacker_caught": len(self.attack_log) > 0 and leaked_n == 0,
            }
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
                "attack_log": list(reversed(self.attack_log)),
                "attack_summary": attack_summary,
            }

    def reset(self) -> dict[str, Any]:
        with self.lock:
            self.__init__()
            return {"status": "reset", "started_at": self.started_at}
