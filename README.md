# 🔐 BankLink-PQ

### Post-Quantum Secure Bank-to-Bank Reconciliation Exchange

**INNERVE 11.0 | Hackathon Project**

BankLink-PQ is a Python-based proof of concept exploring secure exchange of reconciliation documents between two simulated financial institutions using post-quantum cryptography.

It combines post-quantum algorithms, hybrid key establishment, digital signatures and authenticated encryption to protect sensitive data during transfer.

---

## 💡 Project Overview

Financial institutions need to exchange sensitive reconciliation information securely. Traditional cryptographic systems also face potential long-term risks from advances in quantum computing.

BankLink-PQ explores how post-quantum cryptography can strengthen institution-to-institution document exchange.

**The concept is simple:**

- Bank A initiates a secure document transfer.
- Bank B verifies the sender and validates the request.
- The reconciliation document is encrypted and transferred.
- Bank B verifies the document and returns an authenticated receipt.

The exchanged data is synthetic JSON. No actual payments or movement of money take place.

---

## 🔄 How It Works

The protocol follows four main stages:

```mermaid
flowchart TD
    A["🏦 Bank A<br/>Sender"] --> B["1. REQUEST<br/>Signed transfer request"]
    B --> C["🏦 Bank B<br/>Validates request"]
    C --> D["2. OFFER<br/>One-use transfer offer"]
    D --> E["Bank A<br/>Verifies offer"]
    E --> F["3. TRANSFER<br/>Encrypted reconciliation JSON"]
    F --> G["Bank B<br/>Verifies and validates document"]
    G --> H["4. RECEIPT<br/>Authenticated transfer result"]
    H --> I["🏦 Bank A<br/>Verifies receipt"]
```

| Stage | Description |
|---|---|
| REQUEST | Bank A initiates and signs a transfer request. |
| OFFER | Bank B validates the request and prepares a one-use offer. |
| TRANSFER | Bank A sends the protected reconciliation JSON document. |
| RECEIPT | Bank B returns an authenticated transfer result. |

---

## 🔐 Cryptographic Technologies

| Technology | Purpose |
|---|---|
| ML-KEM-1024 | Post-quantum key encapsulation |
| ML-DSA-87 | Post-quantum digital signatures |
| X25519 | Classical key-agreement component |
| HKDF-SHA-384 | Key derivation |
| AES-256-GCM | Authenticated encryption |
| SHA-384 | Cryptographic hashing |
| RFC 8785 (JCS) | JSON canonicalisation |
| TLS 1.3 | Secure network transport |

**Hybrid design:** ML-KEM-1024 and X25519 are intended to form a custom application-level hybrid key-establishment design. This combination is not itself a standardised NIST hybrid protocol and requires independent cryptographic review.

---

## 🛡️ Key Security Objectives

- Post-quantum cryptographic protection.
- Institutional identity authentication.
- Confidentiality and integrity of transferred documents.
- Signed protocol messages and receipts.
- Purpose-bound and expiry-controlled transfers.
- Replay and duplicate-transfer prevention.
- One-use ephemeral transfer state.
- Strict JSON validation.
- Secure communication through TLS 1.3.

These are project objectives; successful implementation must be demonstrated through code, testing and verification.

---

## 🧰 Technology Stack

| Area | Technology |
|---|---|
| Programming language | Python |
| Data format | JSON |
| Post-quantum cryptography | ML-KEM and ML-DSA |
| Classical key agreement | X25519 |
| Encryption | AES-256-GCM |
| Key derivation | HKDF-SHA-384 |
| Data canonicalisation | RFC 8785 |
| Network security | TLS 1.3 |

---

## 🎯 Project Scope

**Included**

- Two simulated financial institutions.
- Controlled LAN-based communication.
- Synthetic reconciliation JSON exchange.
- Post-quantum cryptographic mechanisms.
- Authenticated and encrypted document transfer.
- Transfer validation and replay protection.

**Not included**

- Real banking integration.
- UPI, NEFT, RTGS, IMPS or SWIFT transactions.
- Actual movement or settlement of money.
- Customer-facing banking applications.
- Production banking infrastructure.
- Quantum Key Distribution (QKD).

---

## ⚠️ Limitations

BankLink-PQ is a research and engineering proof of concept, not a production banking system.

- The hybrid key-establishment construction requires independent cryptographic review.
- Exact cryptographic provider support must be verified.
- Identity enrolment, revocation and key recovery require further development.
- Complete protocol integration and end-to-end testing must be demonstrated.
- The project is not NIST-certified or FIPS-validated.

**Current status:** Research, cryptographic implementation and verification in progress.

---

## 👥 Project Team

| Name | Position |
|---|---|
| Gaurav | Post-Quantum Cryptography Implementation and Protocol Technical Design |
| Dnyaneshwar | Protocol Implementation and JSON Application Contract |
| Yashraj | Transport Security, TLS and Storage/Custody |
| Bhavesh | Q&A, Testing and General Project Support |

---

## 📚 Standards and References

**NIST Standards**

- FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM).
- FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA).
- SP 800-227 — Recommendations for Key-Encapsulation Mechanisms.
- SP 800-38D — Galois/Counter Mode (GCM).

**IETF Specifications**

- RFC 5869 — HKDF.
- RFC 7748 — X25519.
- RFC 8785 — JSON Canonicalization Scheme.
- RFC 9846 — The Transport Layer Security (TLS) Protocol Version 1.3.

---

## ▶️ Run the Prototype — Live Two-Dashboard Demo (Bank A ⇄ Bank B)

Prerequisites: Python 3.11+ / 3.12 recommended.

1. `python -m venv .venv` then activate (`.venv\Scripts\Activate.ps1` on Windows, `source .venv/bin/activate` on macOS/Linux)
2. `pip install -r requirements.txt`
3. Verify exact crypto profile on YOUR machine first: `python scripts/crypto_capability_probe.py` (need `"exact_profile_ready": true`)
4. Launch on the presenter laptop: `python run.py` (local) — or `BANKLINK_HOST=0.0.0.0 python run.py` for the three-laptop demo (same Wi-Fi/hotspot on all laptops)
5. Open the dashboards — **three-laptop setup:**
   - **Laptop 1 — Bank A:** `http://<presenter-LAN-IP>:8000/bank-a` → login (**PIN 1111**) → Bank A dashboard only. Paste your file content (Ctrl+V) or upload a .json file, then send.
   - **Laptop 2 — Bank B:** `http://<presenter-LAN-IP>:8000/bank-b` → login (**PIN 2222**) → Bank B dashboard only. Issue the OFFER, watch the decrypted document + RECEIPT arrive live.
   - **Laptop 3 — Attacker tool:** `http://<presenter-LAN-IP>:8000/hacker` (alias `/attack`) → separate standalone attacker website with **no login and no bank account** — it auto-detects transfers from the network capture feed and attacks them (Sniff / Decrypt / MITM / Fake Bank / Replay), exactly like an external network adversary.
   - **Judge screen — Security Monitor:** `http://<presenter-LAN-IP>:8000/monitor` → login (**PIN 7777**) → live verdict (caught & blocked vs data leaked), stats, attack log, activity feed. Each laptop screen is locked to its own dashboard; logins are verified server-side with per-role tokens.
   - **Root `/`:** the Security Monitor judge screen (same as `/monitor`, PIN 7777), including the live animated transfer map — no separate overview screen. Laptop 3 runs `/hacker` + `/monitor` in two browser tabs. Bank/monitor sign-ins persist on the laptop (12-hour tokens in `localStorage`) until logout.
6. Demo flow: Laptop 1 (Bank A login) pastes/uploads the file → **Send signed REQUEST** → Laptop 2 (Bank B login) **Verify & issue OFFER** → Laptop 1 **Encrypt & send TRANSFER** → Laptop 2 decrypts live + signed **RECEIPT** → Laptop 3 attacks (Sniff/Decrypt/MITM/Fake Bank/Replay) while its Security Monitor shows the verdict, and Tamper Lab scenarios (replay, flip_ciphertext, corrupt_signature, tamper_header, non_canonical_json, expired) are all blocked.

**🥷 Hacker Attack Simulator (proof of in-transit protection):** after a successful transfer, the Attacker Console's Hacker Lab simulates a network attacker between Bank A and Bank B trying to steal the file: (1) **Sniff** — captures the envelope on the wire (ciphertext + metadata only, document NOT leaked), (2) **Decrypt** — tries attacker's own ML-KEM/X25519 keys and guessed AES keys (all fail: the AES key needs Bank B's ML-KEM-1024 private key), (3) **MITM modify** — altered ciphertext/header is rejected by Bank A's ML-DSA-87 signature and the AES-GCM tag, (4) **Fake Bank** — forged REQUEST/TRANSFER signed with attacker keys are rejected (needs Bank A's real signature), (5) **Replay** — re-sent stolen envelope rejected (one-use transfer). Honest limit: metadata (sender, filename, size, hash) is visible to a network observer — the *document content* is what stays protected.
7. Tests: `pip install -r requirements-test.txt` then `python -m pytest tests -q` (Windows import issue: set `PYTHONPATH=src` first)

**How the two-laptop demo works:** one server (presenter laptop, `BANKLINK_HOST=0.0.0.0`) hosts both dashboards; both laptops must be on the same Wi-Fi/hotspot, and Python must be allowed through the firewall. Every message travels as the real signed/hybrid-encrypted envelope (ML-KEM-1024 + X25519 → HKDF-SHA-384 → AES-256-GCM, ML-DSA-87 signatures, RFC 8785 canonical JSON) — the wire format is the inter-bank protocol; only the hosting is single-process. Splitting Bank A and Bank B onto two separate servers with TLS is roadmap work (see Limitations). See **RUNBOOK.md** for full steps and Vercel notes.

**Vercel:** pushing this repo to GitHub auto-deploys via `vercel.json` + `api/index.py`. The live link serves the same dashboards (`/`, `/bank-a`, `/bank-b` on your `*.vercel.app` URL). State is in-memory — keys/offers/transfers reset on cold start, so treat the Vercel URL as an ephemeral demo. Local run + probe output is the primary prototype proof.

---

**BankLink-PQ**

*Exploring Post-Quantum Security for Financial Data Exchange.*
