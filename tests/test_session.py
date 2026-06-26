"""
test_session.py — 安全会话层（握手 + 指纹门禁）自动化测试
============================================================
直接驱动 secure_session 的 SessionManager / PeerSession（不开 socket、不开
tkinter），手工在两个 SessionManager 之间传递 dict 消息。
运行: pytest tests/ -v
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from crypto_utils import generate_rsa_keypair, pubkey_to_pem, fingerprint
from secure_session import SessionManager, KEY_CHANGED


def make_pair():
    """造一对已互相导入公钥（但尚未核对）的 SessionManager。"""
    a_priv, a_pub = generate_rsa_keypair()
    b_priv, b_pub = generate_rsa_keypair()
    alice = SessionManager("alice", a_priv, a_pub)
    bob = SessionManager("bob", b_priv, b_pub)
    alice.upsert_peer("bob", pubkey_to_pem(b_pub))
    bob.upsert_peer("alice", pubkey_to_pem(a_pub))
    return alice, bob, (a_priv, a_pub), (b_priv, b_pub)


def do_handshake(alice, bob):
    """完成 alice(字典序较小=发起方)→bob 的握手 + ack（双方都先核对）。"""
    alice.get("bob").mark_verified()
    bob.get("alice").mark_verified()
    hs = alice.get("bob").start_handshake()
    tag = bob.handle_message(hs)
    # 响应方建立后回 ack → 发起方也建立
    ack = {"type": "handshake_ack", "from": "bob", "to": "alice"}
    alice.handle_message(ack)
    return tag


# ── 1. 握手建立同一把共享密钥 ──
def test_handshake_roundtrip_shared_keys():
    alice, bob, _, _ = make_pair()
    tag = do_handshake(alice, bob)
    assert tag == ("handshake", "alice", "established")
    a, b = alice.get("bob"), bob.get("alice")
    assert a.established and b.established
    assert a.channel.key == b.channel.key        # 双方拿到同一把会话密钥


# ── 2. 双向收发 ──
def test_message_exchange_both_directions():
    alice, bob, _, _ = make_pair()
    do_handshake(alice, bob)

    chat = {"type": "chat", "from": "alice", "to": "bob",
            "payload": alice.get("bob").seal("hi bob")}
    assert bob.handle_message(chat) == ("chat", "alice", True, "hi bob")

    chat2 = {"type": "chat", "from": "bob", "to": "alice",
             "payload": bob.get("alice").seal("hi alice")}
    _, _, ok, res = alice.handle_message(chat2)
    assert ok and res == "hi alice"


# ── 3. 端到端重放被拒 ──
def test_replay_rejected_end_to_end():
    alice, bob, _, _ = make_pair()
    do_handshake(alice, bob)

    chat = {"type": "chat", "from": "alice", "to": "bob",
            "payload": alice.get("bob").seal("once")}
    _, _, ok1, _ = bob.handle_message(chat)
    _, _, ok2, reason = bob.handle_message(chat)      # 重放同一个包
    assert ok1 is True
    assert ok2 is False
    assert "Nonce" in reason or "序列号" in reason


# ── 4. MITM：偷换公钥 → 安全码对不上 ──
def test_mitm_swapped_key_fingerprint_mismatch():
    _, a_pub = generate_rsa_keypair()           # 真 Alice
    _, m_pub = generate_rsa_keypair()           # Mallory
    b_priv, b_pub = generate_rsa_keypair()
    bob = SessionManager("bob", b_priv, b_pub)
    bob.upsert_peer("alice", pubkey_to_pem(m_pub))   # bob 收到的"alice"被偷换

    shown = bob.get("alice").fingerprint()
    assert shown != fingerprint(a_pub)          # 带外核对会发现对不上
    assert shown == fingerprint(m_pub)


# ── 5. 硬门禁 + mark_verified 顺序：未核对不建会话，核对后立刻建立 ──
def test_pending_handshake_processed_only_after_verify():
    alice, bob, _, _ = make_pair()
    alice.get("bob").mark_verified()
    hs = alice.get("bob").start_handshake()

    # bob 尚未核对 → 握手被暂存，不建会话
    assert bob.handle_message(hs) == ("handshake", "alice", "need_verify")
    assert bob.get("alice").established is False
    assert bob.get("alice").pending is not None

    # bob 核对后 → 立即建立（钉死：先置 verified 再处理 pending）
    bob.get("alice").mark_verified()
    assert bob.get("alice").established is True


# ── 6. 发起方在收到 ack 前不应 established ──
def test_initiator_not_established_before_ack():
    alice, bob, _, _ = make_pair()
    alice.get("bob").mark_verified()
    bob.get("alice").mark_verified()

    hs = alice.get("bob").start_handshake()
    assert alice.get("bob").established is False    # 发出握手但未收到 ack

    bob.handle_message(hs)                          # bob 建立了
    assert bob.get("alice").established is True

    # alice 收到 ack 后才 established
    ack = {"type": "handshake_ack", "from": "bob", "to": "alice"}
    tag = alice.handle_message(ack)
    assert tag == ("handshake_ack", "bob", "established")
    assert alice.get("bob").established is True


# ── 6. 未建立会话不能发送 ──
def test_unverified_cannot_send():
    alice, _, _, _ = make_pair()
    with pytest.raises(Exception):
        alice.get("bob").seal("nope")
    assert list(alice.broadcast_seal("x")) == []     # 没有 established 会话 → 不产出


# ── 7. 公钥变化清空会话状态（含 pending，守必修项）──
def test_key_change_clears_verified_and_pending():
    alice, _, _, _ = make_pair()
    sess = alice.get("bob")
    sess.mark_verified()
    sess.pending = {"stale": "handshake"}            # 模拟旧公钥下暂存的握手
    assert sess.verified is True

    _, b_pub_new = generate_rsa_keypair()
    res = alice.upsert_peer("bob", pubkey_to_pem(b_pub_new))   # bob 公钥变了
    assert res == KEY_CHANGED
    assert sess.verified is False
    assert sess.established is False
    assert sess.pending is None                      # 必修：pending 必须一并清


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
