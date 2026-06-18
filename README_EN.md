<div align="center">

# 🔐 E2E Secure Chat — End-to-End Encrypted Chat with TCP/IP Attack Defenses

<!-- Badges -->
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![pytest](https://img.shields.io/badge/tested%20with-pytest-0A9EDC?logo=pytest&logoColor=white) ![Crypto](https://img.shields.io/badge/crypto-RSA%20%2B%20AES--GCM%20%2B%20HMAC-orange) ![License](https://img.shields.io/badge/license-MIT-blue)





> An end-to-end encrypted chat system with dedicated defenses against three common TCP/IP attacks, complete with demonstration scripts and an automated test suite.



[中文](README.md) | English

</div>

---

## ✨ Highlights

- **End-to-end encrypted chat**: RSA-2048 key exchange + AES-256-GCM message encryption; the server can never read plaintext
- **A security session actually wired into the chat**: each pair of users negotiates a shared key via a **handshake**, and all messages flow through `SecureChannel` (`secure_session.py`), giving the chat layer real replay & integrity protection
- **Client-side fingerprint hard gate**: you must verify the **safety code** (public-key fingerprint) out-of-band before a session is established / sending is allowed — this stops MITM
- **Single AEAD authentication**: the anti-replay metadata (seq/ts/nonce) is placed in AES-GCM's `associated_data`, so one tag authenticates both ciphertext and metadata — no separate HMAC needed (à la TLS 1.3)
- **Thorough testing**: 31 automated pytest cases + 4 interactive demonstration scripts

---

## 📁 Project Structure

```
e2e-secure-chat/
├── README.md                  Chinese version (中文)
├── README_EN.md               This file (English)
├── requirements.txt           Dependencies
├── .gitignore
│
├── src/                       Core source code
│   ├── crypto_utils.py        Shared crypto module (RSA/AES-GCM/HMAC/fingerprint)
│   ├── secure_protocol.py     Secure message envelope (SecureChannel: AEAD + anti-replay)
│   ├── secure_session.py      Per-peer session mgmt (handshake + fingerprint gate) ★key to wiring it in
│   ├── net_utils.py           Length-prefixed socket I/O (anti packet-sticking)
│   ├── server.py              Chat server (pure relay, sees no plaintext)
│   └── client.py              Chat client (tkinter GUI + safety-code verification)
│
├── demos/                     Attack/defense demonstrations (terminal output)
│   ├── defense1_mitm.py       Anti-MITM: public-key fingerprint verification
│   ├── defense2_replay.py     Anti-replay: sequence number + timestamp + nonce
│   ├── defense3_hmac.py       HMAC authentication (standalone teaching primitive)
│   └── defense_all_in_one.py  Integrated protocol demo (AEAD + anti-replay)
│
├── tests/                     Automated tests
│   ├── test_defenses.py       Defense primitives & SecureChannel (21 cases)
│   ├── test_session.py        Handshake/fingerprint/session layer (7 cases)
│   └── test_server.py         Server duplicate-name check (3 cases)
│
└── docs/                      Documentation
    ├── DESIGN.md              System design (suitable for the proposal)
    └── DEFENSE_README.md      Detailed explanation of each defense
```

---

## 🚀 Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Run the defense demos (easiest — start here)

Each script runs independently, first showing the attack succeeding, then the defense stopping it:

```bash
python3 demos/defense1_mitm.py        # Anti-MITM
python3 demos/defense2_replay.py      # Anti-replay
python3 demos/defense3_hmac.py        # HMAC authentication
python3 demos/defense_all_in_one.py   # Integrated protocol (AEAD + anti-replay)
```

### 3. Run the automated test suite (verify all defenses work)

```bash
pytest tests/ -v
```

Expected output: `31 passed` ✅

### 4. Run the encrypted chat (requires a graphical environment)

```bash
# Terminal 1: start the server
python3 src/server.py

# Terminals 2 and 3: launch a client each (enter different nicknames)
python3 src/client.py
python3 src/client.py
```

> 🔑 **Safety-code verification (anti-MITM, a required step)**: in each client's
> bottom-left "Safety code" panel, compare **out-of-band** that you and your peer
> see the same code, then click "✔ Mark verified". Once both sides verify, a
> secure session is established automatically (the lexicographically smaller name
> initiates); status goes `❓ → ✅ → 🔒`. **You cannot send until a session is
> established** — that is precisely the anti-MITM demonstration.

---

## 🛡️ Defense Overview

| Attack | Defense Mechanism | Core File | Industry Equivalent |
|--------|-------------------|-----------|---------------------|
| Man-in-the-Middle (MITM) | SHA-256 fingerprint + client out-of-band hard gate | `crypto_utils.fingerprint()` + `secure_session.py` | Signal safety numbers, SSH, HTTPS certs |
| Replay | Sequence number + timestamp + nonce (window-bounded) | `secure_protocol.SecureChannel` | TLS sequence numbers, Kerberos, API nonce |
| Session hijacking / tampering | AES-GCM (AEAD), metadata bound via AAD | `secure_protocol.SecureChannel` | TLS 1.3 record layer, IPsec |

Together these guarantee the four fundamental security properties — **confidentiality,
integrity, authenticity, replay resistance** — via fingerprint + AES-GCM(AAD) +
sequence/timestamp/nonce.

> ℹ️ **About HMAC**: AES-GCM is itself an AEAD and already authenticates the ciphertext,
> so the protocol no longer computes a separate HMAC (placing `meta` in the AAD authenticates
> it too). HMAC is kept as a standalone teaching primitive in `crypto_utils` and
> `demos/defense3_hmac.py`.
>
> ⚠️ **This is a teaching minimal version**: each pair uses a **single shared session key**
> and the handshake itself is unsigned, so in theory weaknesses such as "the server reflecting
> your own message back to you" exist. A production design would add ECDH forward secrecy,
> directional keys, and a signed handshake — see "Future Improvements" in `docs/DESIGN.md`.

---

## 📖 Documentation

- `docs/DESIGN.md` — System design and architecture (suitable for the proposal)
- `docs/DEFENSE_README.md` — Detailed rationale for each defense mechanism

---

## 🧪 Test Coverage

| Test Group | Cases | What It Verifies |
|------------|-------|------------------|
| MITM defense | 5 | Fingerprint determinism, uniqueness, detection of key swaps |
| Replay defense | 5 | First accept, replay reject, expiry reject, out-of-order reject, bounded nonce set |
| HMAC defense | 4 | Valid pass, tamper reject, forgery reject, wrong-key reject (standalone primitive) |
| Integrated protocol | 5 | Round-trip, ciphertext tamper, **metadata tamper (AAD)**, forgery reject, sequential |
| Crypto primitives | 2 | Hybrid encryption round-trip, wrong-private-key failure |
| Session/handshake | 7 | Shared-key handshake, two-way exchange, replay, fingerprint mismatch, hard gate, key-change reset |
| Server | 3 | Duplicate-name check (empty/taken/other) |

Total: **31 passed** ✅

---

## ⚖️ Ethics Statement

All "attacks" in this project are simulated demonstrations within a local, isolated environment, used solely to understand defensive principles. They do not target any real network or third-party system.

---

## 📄 License

Released under the MIT License. 
