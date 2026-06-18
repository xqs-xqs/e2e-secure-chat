"""
secure_protocol.py — 安全消息封装协议（AEAD 版）
====================================================
把防护整合成一个 SecureChannel 类：
    ① AES-256-GCM 加密          → 机密性
    ② AES-GCM 认证标签 + meta 入 AAD → 完整性 / 真实性（正文与元数据一并认证）
    ③ 序列号 + 时间戳 + Nonce   → 抗重放
（公钥指纹验证在 secure_session.py / 客户端做，防中间人。）

AES-GCM 本身是 AEAD（认证加密），已经认证了密文正文，因此不需要再单独
计算 HMAC——只要把放在密文之外的防重放元数据（seq/ts/nonce）作为 GCM 的
associated_data 一并认证即可。这正是 TLS 1.3 记录层的做法。

真正的会话密钥交换见 secure_session.py（握手），本模块只负责密钥到手后的
安全收发。本模块复用 crypto_utils 里的 AES-GCM 原语。
"""

import os
import time
import json
import base64

# 兼容两种导入方式：作为包导入 或 直接运行
try:
    from .crypto_utils import aes_encrypt, aes_decrypt
except ImportError:
    from crypto_utils import aes_encrypt, aes_decrypt


class SecureChannel:
    """
    集成防护的安全消息通道（AEAD 版）。
    假设双方已通过密钥交换 + 指纹验证，得到共享的会话密钥。
    """

    def __init__(self, key: bytes, window: int = 30):
        self.key = key                # AES 会话密钥
        self.send_seq = 0             # 发送序列号
        self.recv_last_seq = 0        # 已接收的最大序列号
        self.seen_nonces = {}         # {nonce: ts} 见过的 nonce 及其时间戳（按窗口裁剪）
        self.window = window          # 时间窗口（秒）

    # ── 发送：封装一条安全消息 ──
    def seal(self, plaintext: str) -> dict:
        self.send_seq += 1

        # 防重放元数据（明文可见，但作为 AAD 被一并认证）
        meta = {
            "seq":   self.send_seq,         # 发件序号
            "ts":    time.time(),           # 发件时间
            "nonce": os.urandom(8).hex(),   # 真随机防伪码
        }
        meta_bytes = json.dumps(meta, sort_keys=True).encode()

        # AES-GCM 加密正文，meta 作为 AAD：一个标签同时保护正文与元数据
        nonce_aes, ciphertext = aes_encrypt(self.key, plaintext.encode(), meta_bytes)

        return {
            "meta": meta,
            "nonce_aes": base64.b64encode(nonce_aes).decode(),  
            "ct": base64.b64encode(ciphertext).decode(),
        }

    # ── 接收：先认证，再校新鲜度 ──
    def open(self, packet: dict) -> tuple[bool, str]:
        """返回 (是否接受, 明文或拒绝原因)"""

        meta = packet.get("meta")
        if not meta:
            return False, "❌ 缺少元数据"

        # 步骤 1：AEAD 解密（同时认证 meta 与密文）——篡改 meta 或 ct 都在此失败
        meta_bytes = json.dumps(meta, sort_keys=True).encode()
        try:
            nonce_aes = base64.b64decode(packet["nonce_aes"])
            ct = base64.b64decode(packet["ct"])
            plaintext = aes_decrypt(self.key, nonce_aes, ct, meta_bytes).decode()
        except Exception:
            return False, "❌ 认证失败：消息被篡改或伪造"

        now = time.time()

        # 步骤 2：时间戳（防延迟重放）
        if now - meta["ts"] > self.window:
            return False, "❌ 时间戳过期：可能是延迟重放"

        # 步骤 3：裁剪过期 nonce（已被时间戳拒掉的不必再记），再判重
        #   重放包的 ts 被 AEAD 锁死无法篡改：now-ts>window 必先被步骤2拒，
        #   故只需记住窗口内的 nonce，集合不会无限增长。
        self.seen_nonces = {
            n: t for n, t in self.seen_nonces.items() if now - t <= self.window
        }
        if meta["nonce"] in self.seen_nonces:
            return False, "❌ Nonce 重复：这是一条重放消息"

        # 步骤 4：序列号（防倒退）
        if meta["seq"] <= self.recv_last_seq:
            return False, "❌ 序列号倒退：可能是重放或乱序攻击"

        # 全部通过 → 更新状态
        self.seen_nonces[meta["nonce"]] = meta["ts"]
        self.recv_last_seq = meta["seq"]
        return True, plaintext


def derive_keys() -> bytes:
    """
    生成一把共享会话密钥（AES-256）。
    实际项目中应由密钥交换协议（如 ECDH）产生，这里简化为随机生成；
    在聊天里由 secure_session.py 的握手用 RSA 把它安全送达对端。
    """
    return os.urandom(32)


# 自测
if __name__ == '__main__':
    print("secure_protocol 自测中...")
    key = derive_keys()
    alice = SecureChannel(key)
    bob = SecureChannel(key)

    # 正常消息
    pkt = alice.seal("机密消息")
    ok, result = bob.open(pkt)
    assert ok and result == "机密消息", "正常消息应当成功"
    print(f"  正常消息: OK ('{result}')")

    # 篡改检测（翻转密文比特）
    pkt2 = alice.seal("转账给Bob")
    ct_bytes = bytearray(base64.b64decode(pkt2["ct"]))
    ct_bytes[0] ^= 0xFF
    pkt2["ct"] = base64.b64encode(bytes(ct_bytes)).decode()
    ok, _ = bob.open(pkt2)
    assert not ok, "篡改密文应当被拒绝"
    print("  密文篡改检测: OK")

    # 元数据篡改检测（改 seq，AAD 不匹配）
    pkt3 = alice.seal("正常")
    pkt3["meta"]["seq"] = 999
    ok, _ = bob.open(pkt3)
    assert not ok, "篡改元数据应当被拒绝"
    print("  元数据篡改检测: OK")

    # 重放检测
    pkt4 = alice.seal("第三条")
    bob.open(pkt4)
    ok, _ = bob.open(pkt4)
    assert not ok, "重放消息应当被拒绝"
    print("  重放检测: OK")
    print("✅ secure_protocol 全部自测通过")
