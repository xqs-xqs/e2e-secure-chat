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
- **Three attack defenses**: Man-in-the-Middle (MITM), Replay, and Session Hijacking / Tampering
- **Unified security protocol**: Four layers of protection combined into a single `SecureChannel`, mirroring the core design of TLS / Signal
- **Thorough testing**: 19 automated pytest cases + 4 interactive demonstration scripts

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
│   ├── crypto_utils.py        Shared crypto module (RSA/AES/HMAC/fingerprint)
│   ├── secure_protocol.py     Unified protocol (SecureChannel, 4-layer defense)
│   ├── server.py              Chat server (pure relay, sees no plaintext)
│   └── client.py              Chat client (with tkinter GUI)
│
├── demos/                     Attack/defense demonstrations (terminal output)
│   ├── defense1_mitm.py       Anti-MITM: public-key fingerprint verification
│   ├── defense2_replay.py     Anti-replay: sequence number + timestamp + nonce
│   ├── defense3_hmac.py       Anti-tampering: HMAC authentication
│   └── defense_all_in_one.py  Integrated four-layer defense demo
│
├── tests/                     Automated tests
│   └── test_defenses.py       19 pytest test cases
│
└── docs/                      Documentation
    ├── DESIGN.md              System design (suitable for the proposal)
    ├── DEFENSE_README.md      Detailed explanation of each defense
    └── TEACHING_GUIDE.md      Full learn-and-reproduce guide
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
python3 demos/defense3_hmac.py        # Anti-tampering
python3 demos/defense_all_in_one.py   # Integrated four-layer defense
```

### 3. Run the automated test suite (verify all defenses work)

```bash
pytest tests/ -v
```

Expected output: `19 passed` ✅

### 4. Run the encrypted chat (requires a graphical environment)

```bash
# Terminal 1: start the server
python3 src/server.py

# Terminals 2 and 3: launch a client each (enter different nicknames)
python3 src/client.py
python3 src/client.py
```

---

## 🛡️ Defense Overview

| Attack | Defense Mechanism | Core File | Industry Equivalent |
|--------|-------------------|-----------|---------------------|
| Man-in-the-Middle (MITM) | SHA-256 public-key fingerprint + out-of-band check | `crypto_utils.fingerprint()` | Signal safety numbers, SSH, HTTPS certs |
| Replay | Sequence number + timestamp + nonce | `secure_protocol.SecureChannel` | TLS sequence numbers, Kerberos, API nonce |
| Session hijacking / tampering | HMAC-SHA256 authentication tag | `crypto_utils.compute_hmac()` | TLS MAC, IPsec, JWT signatures |

Together, these four layers guarantee the four fundamental security properties: **confidentiality, integrity, authenticity, and replay resistance**.

---

## 📖 Documentation

- `docs/DESIGN.md` — System design and architecture (suitable for the proposal)
- `docs/DEFENSE_README.md` — Detailed rationale for each defense mechanism
- `docs/TEACHING_GUIDE.md` — Full guide for learning and reproducing the project from scratch

---

## 🧪 Test Coverage

| Test Group | Cases | What It Verifies |
|------------|-------|------------------|
| MITM defense | 5 | Fingerprint determinism, uniqueness, detection of key swaps |
| Replay defense | 4 | First accept, replay reject, expiry reject, out-of-order reject |
| HMAC defense | 4 | Valid pass, tamper reject, forgery reject, wrong-key reject |
| Integrated protocol | 4 | Round-trip, bit-flip detection, forgery reject, sequential messages |
| Crypto primitives | 2 | Hybrid encryption round-trip, wrong-private-key failure |

---

## ⚖️ Ethics Statement

All "attacks" in this project are simulated demonstrations within a local, isolated environment, used solely to understand defensive principles. They do not target any real network or third-party system.

---

## 📄 License

Released under the MIT License. 
