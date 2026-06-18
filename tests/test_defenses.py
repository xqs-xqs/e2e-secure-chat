"""
test_defenses.py — 防御机制自动化测试
========================================
用 pytest 验证各类防御都有效。
运行: pytest tests/ -v   (在项目根目录)

每个测试都遵循同一逻辑：
  - 证明【没有防御时】攻击会成功
  - 证明【启用防御后】攻击被拦截
  - 证明【正常消息】不受影响
"""

import sys
import os
import time
import base64
import pytest

# 把 src 加入导入路径
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

import secure_protocol
from crypto_utils import (
    generate_rsa_keypair, fingerprint,
    encrypt_message, decrypt_message,
    compute_hmac, verify_hmac,
)
from secure_protocol import SecureChannel, derive_keys


# ═══════════════════════════════════════════════
# 测试组 1：公钥指纹验证（防 MITM）
# ═══════════════════════════════════════════════

class TestMITMDefense:

    def test_attack_succeeds_without_verification(self):
        """没有指纹验证时，偷换的公钥无法被识别（攻击成功）"""
        _, alice_pub = generate_rsa_keypair()
        _, mallory_pub = generate_rsa_keypair()
        # Bob 收到的是 Mallory 的公钥，但没有核对手段
        received = mallory_pub
        # 在没有"真实指纹"对照的情况下，Bob 无从判断
        is_alice = (fingerprint(received) == fingerprint(alice_pub))
        assert is_alice is False  # 公钥确实被换了，但若不核对就发现不了

    def test_defense_detects_swapped_key(self):
        """启用指纹验证后，偷换的公钥指纹对不上，攻击被发现"""
        _, alice_pub = generate_rsa_keypair()
        _, mallory_pub = generate_rsa_keypair()

        alice_true_fp = fingerprint(alice_pub)   # 带外获得的真实指纹
        received_fp = fingerprint(mallory_pub)   # 网络上收到的（被换过）

        assert received_fp != alice_true_fp  # 指纹不匹配 → 检测到攻击

    def test_legit_key_passes(self):
        """合法公钥的指纹应当匹配，正常通过"""
        _, alice_pub = generate_rsa_keypair()
        alice_true_fp = fingerprint(alice_pub)
        # Bob 收到的就是 Alice 真实的公钥
        received_fp = fingerprint(alice_pub)
        assert received_fp == alice_true_fp

    def test_fingerprint_is_deterministic(self):
        """同一个公钥每次算出的指纹必须一致"""
        _, pub = generate_rsa_keypair()
        assert fingerprint(pub) == fingerprint(pub)

    def test_different_keys_different_fingerprints(self):
        """不同公钥的指纹必须不同"""
        _, pub1 = generate_rsa_keypair()
        _, pub2 = generate_rsa_keypair()
        assert fingerprint(pub1) != fingerprint(pub2)


# ═══════════════════════════════════════════════
# 测试组 2：防重放（序列号 + 时间戳 + Nonce）
# ═══════════════════════════════════════════════

class TestReplayDefense:

    def test_first_message_accepted(self):
        """第一次收到的合法消息应被接受"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key)

        pkt = alice.seal("第一条消息")
        ok, result = bob.open(pkt)
        assert ok is True
        assert result == "第一条消息"

    def test_replay_is_rejected(self):
        """重放同一条消息（相同 nonce/seq）应被拒绝"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key)

        pkt = alice.seal("转账消息")
        ok1, _ = bob.open(pkt)
        ok2, reason = bob.open(pkt)  # 重放

        assert ok1 is True       # 第一次成功
        assert ok2 is False      # 重放被拒
        assert "Nonce" in reason or "序列号" in reason

    def test_expired_message_rejected(self, monkeypatch):
        """超过时间窗口的消息应被拒绝（meta 入 AAD，无法事后篡改时间戳，
        故用 monkeypatch 让 seal 盖一个很久以前的合法时间戳）"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key, window=1)  # 1秒窗口

        monkeypatch.setattr(secure_protocol.time, "time", lambda: 1000.0)
        pkt = alice.seal("旧消息")                       # ts=1000
        monkeypatch.setattr(secure_protocol.time, "time", lambda: 1000.0 + 10)
        ok, reason = bob.open(pkt)                        # now=1010 → 过期
        assert ok is False
        assert "过期" in reason

    def test_out_of_order_sequence_rejected(self):
        """序列号倒退的消息应被拒绝"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key)

        pkt1 = alice.seal("消息1")
        pkt2 = alice.seal("消息2")

        bob.open(pkt2)            # 先收 seq=2
        ok, reason = bob.open(pkt1)  # 再收 seq=1（倒退）
        assert ok is False
        assert "序列号" in reason

    def test_nonce_set_pruned_after_window(self, monkeypatch):
        """seen_nonces 应按时间窗口裁剪，不会无限增长（改进 A）"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key, window=5)

        # t=1000：第一条被接受，nonce 入集合
        monkeypatch.setattr(secure_protocol.time, "time", lambda: 1000.0)
        p1 = alice.seal("一")
        ok, _ = bob.open(p1)
        assert ok and len(bob.seen_nonces) == 1

        # t=1100（远超 window）：第二条被接受，旧 nonce 应被裁掉
        monkeypatch.setattr(secure_protocol.time, "time", lambda: 1100.0)
        p2 = alice.seal("二")
        ok, _ = bob.open(p2)
        assert ok
        assert len(bob.seen_nonces) == 1                 # 集合有界
        assert p1["meta"]["nonce"] not in bob.seen_nonces

        # 旧消息此时被重放 → 由时间戳（而非 nonce）拒绝
        ok, reason = bob.open(p1)
        assert ok is False
        assert "过期" in reason


# ═══════════════════════════════════════════════
# 测试组 3：HMAC 防篡改 / 防伪造（独立教学原语，仍保留于 crypto_utils）
# ═══════════════════════════════════════════════

class TestHMACDefense:

    def test_valid_hmac_passes(self):
        """正确的 HMAC 标签应通过验证"""
        key = os.urandom(32)
        msg = b"hello"
        tag = compute_hmac(key, msg)
        assert verify_hmac(key, msg, tag) is True

    def test_tampered_message_rejected(self):
        """消息被篡改后，HMAC 验证应失败"""
        key = os.urandom(32)
        original = b"transfer to Bob"
        tag = compute_hmac(key, original)

        tampered = b"transfer to Mallory"
        assert verify_hmac(key, tampered, tag) is False

    def test_forged_tag_rejected(self):
        """没有密钥伪造的标签应被拒绝"""
        key = os.urandom(32)
        msg = b"fake message"
        forged_tag = os.urandom(32).hex()
        assert verify_hmac(key, msg, forged_tag) is False

    def test_wrong_key_rejected(self):
        """用错误密钥算出的标签应被拒绝"""
        key1 = os.urandom(32)
        key2 = os.urandom(32)
        msg = b"message"
        tag = compute_hmac(key1, msg)
        assert verify_hmac(key2, msg, tag) is False


# ═══════════════════════════════════════════════
# 测试组 4：整合协议（端到端，AEAD 版）
# ═══════════════════════════════════════════════

class TestSecureChannel:

    def test_normal_message_round_trip(self):
        """正常消息能完整加解密往返"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key)

        msg = "机密消息 with 中文 🔐"
        pkt = alice.seal(msg)
        ok, result = bob.open(pkt)
        assert ok is True
        assert result == msg

    def test_bit_flip_tampering_detected(self):
        """密文比特翻转应被 AEAD 认证检测"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key)

        pkt = alice.seal("转账给Bob")
        ct_bytes = bytearray(base64.b64decode(pkt["ct"]))
        ct_bytes[0] ^= 0xFF
        pkt["ct"] = base64.b64encode(bytes(ct_bytes)).decode()

        ok, reason = bob.open(pkt)
        assert ok is False
        assert "认证" in reason

    def test_meta_tampering_detected(self):
        """篡改密文之外的元数据（seq）应被 AAD 认证检测（去 HMAC 后的关键保证）"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key)

        pkt = alice.seal("正常消息")
        pkt["meta"]["seq"] = 999          # meta 在 AAD 内，改动即破坏认证
        ok, reason = bob.open(pkt)
        assert ok is False
        assert "认证" in reason

    def test_forged_packet_rejected(self):
        """完全伪造的包应被拒绝"""
        key = derive_keys()
        bob = SecureChannel(key)

        fake = {
            "meta": {"seq": 1, "ts": time.time(), "nonce": os.urandom(8).hex()},
            "nonce_aes": base64.b64encode(os.urandom(12)).decode(),
            "ct": base64.b64encode(os.urandom(32)).decode(),
        }
        ok, reason = bob.open(fake)
        assert ok is False

    def test_multiple_messages_in_sequence(self):
        """连续多条消息应按序正常接收"""
        key = derive_keys()
        alice = SecureChannel(key)
        bob = SecureChannel(key)

        messages = ["第一条", "第二条", "第三条", "第四条"]
        for msg in messages:
            pkt = alice.seal(msg)
            ok, result = bob.open(pkt)
            assert ok is True
            assert result == msg


# ═══════════════════════════════════════════════
# 测试组 5：基础加密原语
# ═══════════════════════════════════════════════

class TestCryptoPrimitives:

    def test_hybrid_encryption_round_trip(self):
        """混合加密（RSA+AES）应能正确往返"""
        priv, pub = generate_rsa_keypair()
        msg = "测试消息"
        payload = encrypt_message(msg, pub)
        decrypted = decrypt_message(payload, priv)
        assert decrypted == msg

    def test_wrong_private_key_fails_decryption(self):
        """用错误的私钥应无法解密"""
        _, pub = generate_rsa_keypair()
        wrong_priv, _ = generate_rsa_keypair()
        payload = encrypt_message("secret", pub)
        with pytest.raises(Exception):
            decrypt_message(payload, wrong_priv)


if __name__ == '__main__':
    # 允许直接 python3 运行（不依赖 pytest 命令）
    pytest.main([__file__, '-v'])
