"""
secure_session.py — 每个对端的安全会话管理（握手 + 指纹门禁）
================================================================
把 SecureChannel 真正接进聊天：
  - 每个对端一个 PeerSession，维护指纹核对状态与会话密钥。
  - 通过「握手」在现有 RSA 混合加密之上传输一把共享会话密钥（只传 1 把）。
  - 硬门禁：必须先带外核对指纹（mark_verified）才会建立会话 / 才能收发。

本模块不依赖 tkinter，便于 headless 单测。
"""

import os
import base64

# 兼容两种导入方式：作为包导入 或 直接运行
try:
    from .crypto_utils import (
        fingerprint, pem_to_pubkey, encrypt_message, decrypt_message,
    )
    from .secure_protocol import SecureChannel
except ImportError:
    from crypto_utils import (
        fingerprint, pem_to_pubkey, encrypt_message, decrypt_message,
    )
    from secure_protocol import SecureChannel


KEY_CHANGED = "KEY_CHANGED"   # upsert_peer 检测到对端公钥变化时的返回标志


class PeerSession:
    """
    一个对端的安全会话状态机。
    握手只传一把 32 字节会话密钥（用对方 RSA 公钥加密）。
    """

    def __init__(self, my_name, my_priv, my_pub, peer_name, peer_pubkey):
        self.my_name = my_name
        self.my_priv = my_priv
        self.my_pub = my_pub
        self.peer_name = peer_name
        self.peer_pubkey = peer_pubkey      # 公钥对象
        self.verified = False               # 用户是否已带外核对指纹
        self.established = False             # 会话密钥是否已就绪
        self.channel = None                 # SecureChannel
        self.pending = None                 # 已收到但因未核对而暂存的握手
        self._session_key = None

    # ── 指纹核对 ──
    def fingerprint(self):
        return fingerprint(self.peer_pubkey)

    def is_initiator(self):
        """按字典序确定唯一发起方，避免双方各生成一把密钥冲突。"""
        return self.my_name < self.peer_name

    def mark_verified(self):
        """
        用户带外核对通过后调用。**顺序钉死**：先置 verified=True，再处理
        暂存的握手——否则 on_handshake 看到 verified=False 会把握手又存回
        pending，会话永远建不起来、点「标记已验证」无反应。
        """
        self.verified = True
        if self.pending:
            self.on_handshake(self.pending)
            self.pending = None

    # ── 握手 ──
    def start_handshake(self) -> dict:
        """
        发起方：生成会话密钥，返回要发给对端的 handshake 消息（密钥用对端 RSA
        公钥加密）。要求已 verified；幂等。
        注意：发起方此时**不**标记 established，需等对端回复 handshake_ack 后
        才建 SecureChannel，确保双方状态同步。
        """
        if not self.verified:
            raise RuntimeError("必须先核对指纹再发起握手")
        if self._session_key is None:
            self._session_key = os.urandom(32)
        payload = encrypt_message(
            base64.b64encode(self._session_key).decode(), self.peer_pubkey
        )
        return {
            "type": "handshake",
            "from": self.my_name,
            "to": self.peer_name,
            "payload": payload,
        }

    def on_handshake(self, msg) -> str:
        """
        响应方：收到握手。硬门禁——未核对则暂存为 pending、不建会话；已核对
        则解出会话密钥、建 SecureChannel、返回 'established'（需回复 ack）。
        """
        if not self.verified:
            self.pending = msg
            return "need_verify"
        b64key = decrypt_message(msg["payload"], self.my_priv)
        self._session_key = base64.b64decode(b64key)
        self.channel = SecureChannel(self._session_key)
        self.established = True
        return "established"

    def on_handshake_ack(self) -> str:
        """
        发起方：收到对端的 handshake_ack，确认对端已建好通道。
        此时才建 SecureChannel 并标记 established。
        """
        if self._session_key is None:
            return "no_pending_handshake"
        if not self.established:
            self.channel = SecureChannel(self._session_key)
            self.established = True
        return "established"

    # ── 收发（要求会话已建立）──
    def seal(self, plaintext: str) -> dict:
        if not self.established:
            raise RuntimeError("会话尚未建立，不能发送")
        return self.channel.seal(plaintext)

    def open(self, packet: dict):
        if not self.established:
            return False, "会话尚未建立"
        return self.channel.open(packet)


class SessionManager:
    """多对端会话管理：每个对端一个 PeerSession。"""

    def __init__(self, my_name, my_priv, my_pub):
        self.my_name = my_name
        self.my_priv = my_priv
        self.my_pub = my_pub
        self.sessions = {}     # {peer_name: PeerSession}

    def upsert_peer(self, peer_name, pubkey_pem):
        """
        来自 user_list。新对端→新建 PeerSession（返回 None）。
        已存在但公钥变化→更新为新公钥并清空所有会话状态（含 pending），返回
        KEY_CHANGED 作为 MITM 警报。
        """
        new_pub = pem_to_pubkey(pubkey_pem)
        sess = self.sessions.get(peer_name)
        if sess is None:
            self.sessions[peer_name] = PeerSession(
                self.my_name, self.my_priv, self.my_pub, peer_name, new_pub
            )
            return None
        if fingerprint(new_pub) != fingerprint(sess.peer_pubkey):
            # 公钥变了：旧握手一律作废，必须重新核对。
            # 必修：pending 也要清——否则旧 pending 会用旧密钥建出与对端
            #       新密钥不一致的会话，表现为「显示已建立但消息全部认证失败」。
            sess.peer_pubkey = new_pub
            sess.verified = False
            sess.established = False
            sess.channel = None
            sess.pending = None
            sess._session_key = None
            return KEY_CHANGED
        return None

    def get(self, peer_name):
        return self.sessions.get(peer_name)

    def verified_peers(self):
        return [n for n, s in self.sessions.items() if s.verified]

    def established_peers(self):
        return [n for n, s in self.sessions.items() if s.established]

    def handle_message(self, msg):
        """
        客户端对每条 handshake/handshake_ack/chat 调用。返回标签元组供 GUI 渲染：
          ("handshake", peer, status)   status ∈ {need_verify, established, unknown_peer}
          ("handshake_ack", peer, status)  status ∈ {established, no_pending_handshake, unknown_peer}
          ("chat", peer, ok, text_or_reason)
          ("ignored", peer, None)
        """
        mtype = msg.get("type")
        peer = msg.get("from")
        sess = self.sessions.get(peer)

        if mtype == "handshake":
            if sess is None:
                return ("handshake", peer, "unknown_peer")
            status = sess.on_handshake(msg)
            # 响应方建立成功后，需要给发起方发 ack（由调用方处理）
            return ("handshake", peer, status)

        if mtype == "handshake_ack":
            if sess is None:
                return ("handshake_ack", peer, "unknown_peer")
            return ("handshake_ack", peer, sess.on_handshake_ack())

        if mtype == "chat":
            if sess is None or not sess.established:
                return ("chat", peer, False, "会话未建立")
            ok, res = sess.open(msg["payload"])
            return ("chat", peer, ok, res)

        return ("ignored", peer, None)

    def broadcast_seal(self, text):
        """对每个已建立会话封一条，逐个 yield (peer_name, chat_msg)。"""
        for name, sess in self.sessions.items():
            if sess.established:
                yield name, {
                    "type": "chat",
                    "from": self.my_name,
                    "to": name,
                    "payload": sess.seal(text),
                }


# 自测
if __name__ == '__main__':
    try:
        from .crypto_utils import generate_rsa_keypair, pubkey_to_pem
    except ImportError:
        from crypto_utils import generate_rsa_keypair, pubkey_to_pem

    print("secure_session 自测中...")
    a_priv, a_pub = generate_rsa_keypair()
    b_priv, b_pub = generate_rsa_keypair()
    alice = SessionManager("alice", a_priv, a_pub)
    bob = SessionManager("bob", b_priv, b_pub)

    alice.upsert_peer("bob", pubkey_to_pem(b_pub))
    bob.upsert_peer("alice", pubkey_to_pem(a_pub))

    # 双方核对
    alice.get("bob").mark_verified()
    bob.get("alice").mark_verified()

    # alice 是发起方（"alice" < "bob"）
    hs = alice.get("bob").start_handshake()
    assert not alice.get("bob").established, "发起方发出握手后不应立刻 established"
    tag = bob.handle_message(hs)
    assert tag == ("handshake", "alice", "established"), tag
    assert bob.get("alice").established

    # bob 回复 ack → alice 收到后才 established
    ack = {"type": "handshake_ack", "from": "bob", "to": "alice"}
    tag2 = alice.handle_message(ack)
    assert tag2 == ("handshake_ack", "bob", "established"), tag2
    assert alice.get("bob").established

    # 双向收发
    chat = {"type": "chat", "from": "alice", "to": "bob",
            "payload": alice.get("bob").seal("你好 Bob 🔐")}
    kind, peer, ok, res = bob.handle_message(chat)
    assert ok and res == "你好 Bob 🔐", (ok, res)
    print(f"  握手 + 收发: OK ('{res}')")

    # 重放被拒
    _, _, ok2, _ = bob.handle_message(chat)
    assert not ok2, "重放应当被拒绝"
    print("  重放拒绝: OK")
    print("✅ secure_session 全部自测通过")
