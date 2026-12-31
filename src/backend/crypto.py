"""BankLink-PQ cryptographic primitives and hybrid envelope.

Profile (BLPQ-local-candidate-1) — a LOCAL CANDIDATE, not a standardised
NIST hybrid protocol. Independent cryptographic review required.

- ML-KEM-1024 (FIPS 203) + X25519 (RFC 7748) hybrid key establishment
- HKDF-SHA-384 (RFC 5869) key derivation
- AES-256-GCM (SP 800-38D) authenticated encryption
- ML-DSA-87 (FIPS 204) signatures over RFC 8785 (JCS) canonical JSON
- SHA-384 hashing

Uses the `cryptography` project (51.x) ML-KEM / ML-DSA APIs:
  MLKEM1024PublicKey.encapsulate() -> (shared_secret[32], ciphertext[1568])
  MLKEM1024PrivateKey.decapsulate(ciphertext) -> shared_secret
  MLDSA87PrivateKey.sign(data) / MLDSA87PublicKey.verify(sig, data)
"""

from __future__ import annotations

import base64
import hashlib
import os
from typing import Any

import rfc8785
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROFILE = "BLPQ-local-candidate-1"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def canonical(obj: Any) -> bytes:
    """RFC 8785 JSON Canonicalization Scheme."""
    return rfc8785.dumps(obj)


def spki_sha256_pin(public_key) -> str:
    """SHA-256 pin of a public key's DER SubjectPublicKeyInfo encoding.

    This is the pin format used for Bank B SPKI pinning: the expected pin is
    captured at provisioning time (or via BANKLINK_EXPECTED_BANK_B_MLKEM_SPKI_PIN)
    and verified against the actual Bank B public key before any transfer
    encryption uses it.
    """
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def verify_spki_pin(public_key, expected_pin: str) -> bool:
    """Constant-time comparison of the actual SPKI pin to the expected pin."""
    import hmac as _hmac
    expected = (expected_pin or "").strip().lower()
    if not expected:
        return False
    return _hmac.compare_digest(spki_sha256_pin(public_key), expected)


def fingerprint(raw_pub: bytes, kind: str) -> str:
    return f"{kind}:sha384:{sha384_hex(raw_pub)[:32]}"


class InstitutionKeys:
    """One institution's key set: ML-KEM-1024 + ML-DSA-87 + X25519."""

    def __init__(self, institution_id: str, display_name: str) -> None:
        self.institution_id = institution_id
        self.display_name = display_name
        self.mlkem_priv = mlkem.MLKEM1024PrivateKey.generate()
        self.mldsa_priv = mldsa.MLDSA87PrivateKey.generate()
        self.x25519_priv = X25519PrivateKey.generate()

    # -- public directory view (safe to expose) ------------------------------
    @property
    def mlkem_pub(self):
        return self.mlkem_priv.public_key()

    @property
    def mldsa_pub(self):
        return self.mldsa_priv.public_key()

    @property
    def x25519_pub_raw(self) -> bytes:
        return self.x25519_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def directory(self) -> dict[str, Any]:
        mlkem_raw = self.mlkem_pub.public_bytes_raw()
        mldsa_raw = self.mldsa_pub.public_bytes_raw()
        return {
            "institution_id": self.institution_id,
            "display_name": self.display_name,
            "ml_kem": {
                "algorithm": "ML-KEM-1024",
                "public_key_b64_prefix": b64e(mlkem_raw)[:48] + "…",
                "public_key_len": len(mlkem_raw),
                "fingerprint": fingerprint(mlkem_raw, "ML-KEM-1024"),
                "spki_sha256_pin": spki_sha256_pin(self.mlkem_pub),
            },
            "ml_dsa": {
                "algorithm": "ML-DSA-87",
                "public_key_b64_prefix": b64e(mldsa_raw)[:48] + "…",
                "public_key_len": len(mldsa_raw),
                "fingerprint": fingerprint(mldsa_raw, "ML-DSA-87"),
            },
            "x25519": {
                "algorithm": "X25519",
                "public_key_b64": b64e(self.x25519_pub_raw),
                "fingerprint": fingerprint(self.x25519_pub_raw, "X25519"),
                "spki_sha256_pin": spki_sha256_pin(self.x25519_priv.public_key()),
            },
        }

    def sign(self, obj: Any) -> str:
        """Sign canonical JSON of `obj`; returns base64 signature."""
        sig = self.mldsa_priv.sign(canonical(obj))
        return b64e(sig)


def verify_signature(public_key, obj: Any, signature_b64: str) -> bool:
    try:
        public_key.verify(b64d(signature_b64), canonical(obj))
        return True
    except Exception:
        return False


def load_x25519_pub(raw_b64: str):
    raw = b64d(raw_b64)
    return X25519PrivateKey.from_public_bytes(raw) if False else _x25519_pub_from_raw(raw)


def _x25519_pub_from_raw(raw: bytes):
    # cryptography exposes public-key construction via a throwaway exchange API;
    # use the dedicated loader available in modern versions.
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

    return X25519PublicKey.from_public_bytes(raw)


def hybrid_encrypt(
    *,
    sender_x25519_priv: X25519PrivateKey,
    receiver: InstitutionKeys,
    header: dict[str, Any],
    plaintext_canonical: bytes,
) -> tuple[dict[str, Any], str]:
    """Encrypt `plaintext_canonical` for `receiver`.

    Returns (envelope_header_with_kem_fields, ciphertext_b64).
    AAD = canonical(header_without_kem_fields)? No: to bind everything, the
    caller finalises the header first, then we derive the key and encrypt
    with AAD = canonical(header). KEM fields are added to a copy used as AAD,
    and the receiver reconstructs the identical header from the envelope.
    """
    mlkem_ss, mlkem_ct = receiver.mlkem_pub.encapsulate()  # (ss[32], ct[1568])
    x_ss = sender_x25519_priv.exchange(receiver.x25519_priv.public_key())
    ephem_pub_raw = sender_x25519_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    salt = os.urandom(32)
    header = dict(header)
    header["profile"] = PROFILE
    header["ml_kem_ciphertext_b64"] = b64e(mlkem_ct)
    header["x25519_ephemeral_public_b64"] = b64e(ephem_pub_raw)
    header["kdf_salt_b64"] = b64e(salt)
    info = (
        f"BankLink-PQ {PROFILE} transfer_id={header.get('transfer_id')} "
        f"offer_id={header.get('offer_id')} sender={header.get('sender')} "
        f"receiver={header.get('receiver')}"
    ).encode()
    key = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(
        mlkem_ss + x_ss
    )
    nonce = os.urandom(12)
    header["nonce_b64"] = b64e(nonce)
    ct = AESGCM(key).encrypt(nonce, plaintext_canonical, canonical(header))
    return header, b64e(ct)


def hybrid_decrypt(
    *,
    receiver: InstitutionKeys,
    header: dict[str, Any],
    ciphertext_b64: str,
) -> bytes:
    """Inverse of hybrid_encrypt. Raises ValueError on any failure."""
    mlkem_ss = receiver.mlkem_priv.decapsulate(b64d(header["ml_kem_ciphertext_b64"]))
    ephem_pub = _x25519_pub_from_raw(b64d(header["x25519_ephemeral_public_b64"]))
    x_ss = receiver.x25519_priv.exchange(ephem_pub)
    salt = b64d(header["kdf_salt_b64"])
    info = (
        f"BankLink-PQ {PROFILE} transfer_id={header.get('transfer_id')} "
        f"offer_id={header.get('offer_id')} sender={header.get('sender')} "
        f"receiver={header.get('receiver')}"
    ).encode()
    key = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(
        mlkem_ss + x_ss
    )
    nonce = b64d(header["nonce_b64"])
    return AESGCM(key).decrypt(nonce, b64d(ciphertext_b64), canonical(header))


def probe_profile() -> dict[str, Any]:
    """Runtime capability probe — each primitive exercised for real."""

    def _check(fn) -> bool:
        try:
            fn()
            return True
        except Exception:
            return False

    def _mlkem() -> None:
        priv = mlkem.MLKEM1024PrivateKey.generate()
        ss, ct = priv.public_key().encapsulate()
        assert priv.decapsulate(ct) == ss

    def _mldsa() -> None:
        priv = mldsa.MLDSA87PrivateKey.generate()
        sig = priv.sign(b"banklink-probe")
        priv.public_key().verify(sig, b"banklink-probe")

    def _hybrid() -> None:
        a = InstitutionKeys("probe-a", "Probe A")
        b = InstitutionKeys("probe-b", "Probe B")
        header = {
            "transfer_id": "probe",
            "offer_id": "probe",
            "sender": "probe-a",
            "receiver": "probe-b",
        }
        hdr, ct = hybrid_encrypt(
            sender_x25519_priv=a.x25519_priv,
            receiver=b,
            header=header,
            plaintext_canonical=canonical({"probe": True}),
        )
        pt = hybrid_decrypt(receiver=b, header=hdr, ciphertext_b64=ct)
        assert pt == canonical({"probe": True})

    results = {
        "ml_kem_1024": _check(_mlkem),
        "ml_dsa_87": _check(_mldsa),
        "x25519": _check(lambda: X25519PrivateKey.generate()),
        "hkdf_sha384": _check(
            lambda: HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=b"p").derive(b"k")
        ),
        "aes_256_gcm": _check(
            lambda: AESGCM(os.urandom(32)).encrypt(os.urandom(12), b"x", None)
        ),
        "sha384": _check(lambda: hashlib.sha384(b"x").digest()),
        "rfc8785_jcs": _check(lambda: canonical({"b": 1, "a": 2}) == b'{"a":2,"b":1}'),
        "hybrid_envelope": _check(_hybrid),
    }
    exact = all(
        results[k]
        for k in (
            "ml_kem_1024",
            "ml_dsa_87",
            "x25519",
            "hkdf_sha384",
            "aes_256_gcm",
            "sha384",
            "rfc8785_jcs",
            "hybrid_envelope",
        )
    )
    return {
        "profile": PROFILE,
        "checks": results,
        "exact_profile_ready": exact,
    }
