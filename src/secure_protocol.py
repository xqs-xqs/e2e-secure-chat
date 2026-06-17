"""
secure_protocol.py — 安全消息封装协议
========================================
把四重防护整合成一个 SecureChannel 类：
    ① 公钥指纹验证  → 防中间人 (MITM)
    ② 序列号+时间戳+Nonce → 防重放 (Replay)
    ③ HMAC 认证标签 → 防篡改/伪造
    ④ AES-GCM 加密  → 保证机密性

这是 TLS / Signal / IPsec 等工业协议的简化核心。
本模块复用 crypto_utils 里的加密原语。
"""

import os
import time
import json

# 兼容两种导入方式：作为包导入 或 直接运行
try:
    from .crypto_utils import compute_hmac, verify_hmac, aes_encrypt, aes_decrypt
except ImportError:
    from crypto_utils import compute_hmac, verify_hmac, aes_encrypt, aes_decrypt

import base64


class SecureChannel:
    """
    集成四重防护的安全消息通道。
    假设双方已通过密钥交换 + 指纹验证，得到共享的加密密钥和认证密钥。
    """

    def __init__(self, enc_key: bytes, mac_key: bytes, window: int = 30):
        self.enc_key = enc_key        # AES 加密密钥
        self.mac_key = mac_key        # HMAC 认证密钥
        self.send_seq = 0             # 发送序列号
        self.recv_last_seq = 0        # 已接收的最大序列号
        self.seen_nonces = set()      # 见过的 nonce
        self.window = window          # 时间窗口（秒）

    # ── 发送：封装一条安全消息 ──
    def seal(self, plaintext: str) -> dict:
        self.send_seq += 1

        # 防重放元数据
        meta = {
            "seq":   self.send_seq,         # 发件序号
            "ts":    time.time(),           # 发件时间
            "nonce": os.urandom(8).hex(),   # 真随机防伪码
        }

        # ① 加密正文（机密性）
        nonce_aes, ciphertext = aes_encrypt(self.enc_key, plaintext.encode())

        packet = {
            "meta": meta,
            "nonce_aes": base64.b64encode(nonce_aes).decode(),  
            "ct": base64.b64encode(ciphertext).decode(),
        }

        # ② 对整个包算 HMAC（完整性 + 真实性）
        packet_bytes = json.dumps(packet, sort_keys=True).encode()  # 按字典序排序后再加密
        packet["hmac"] = compute_hmac(self.mac_key, packet_bytes)

        return packet

    # ── 接收：逐层验证 ──
    def open(self, packet: dict) -> tuple[bool, str]:
        """返回 (是否接受, 明文或拒绝原因)"""

        # 步骤 1：先验 HMAC（完整性优先）
        received_hmac = packet.get("hmac")
        if not received_hmac:
            return False, "❌ 缺少 HMAC 标签"
        packet_copy = {k: v for k, v in packet.items() if k != "hmac"}
        packet_bytes = json.dumps(packet_copy, sort_keys=True).encode()
        if not verify_hmac(self.mac_key, packet_bytes, received_hmac):
            return False, "❌ HMAC 验证失败：消息被篡改或伪造"

        meta = packet["meta"]
        now = time.time()

        # 步骤 2：时间戳（防延迟重放）
        if now - meta["ts"] > self.window:
            return False, "❌ 时间戳过期：可能是延迟重放"

        # 步骤 3：nonce（防重复）
        if meta["nonce"] in self.seen_nonces:
            return False, "❌ Nonce 重复：这是一条重放消息"

        # 步骤 4：序列号（防倒退）
        if meta["seq"] <= self.recv_last_seq:
            return False, "❌ 序列号倒退：可能是重放或乱序攻击"

        # 步骤 5：解密（机密性）
        try:
            nonce_aes = base64.b64decode(packet["nonce_aes"])
            ct = base64.b64decode(packet["ct"])
            plaintext = aes_decrypt(self.enc_key, nonce_aes, ct).decode()
        except Exception:
            return False, "❌ 解密失败"

        # 全部通过 → 更新状态
        self.seen_nonces.add(meta["nonce"])
        self.recv_last_seq = meta["seq"]
        return True, plaintext


def derive_keys() -> tuple[bytes, bytes]:
    """
    生成一对共享密钥（加密密钥 + 认证密钥）。
    实际项目中这应该由密钥交换协议（如 ECDH）产生，这里简化为随机生成。
    """
    return os.urandom(32), os.urandom(32)


# 自测
if __name__ == '__main__':
    print("secure_protocol 自测中...")
    enc_key, mac_key = derive_keys()
    alice = SecureChannel(enc_key, mac_key)
    bob = SecureChannel(enc_key, mac_key)

    # 正常消息
    pkt = alice.seal("机密消息")
    ok, result = bob.open(pkt)
    assert ok and result == "机密消息", "正常消息应当成功"
    print(f"  正常消息: OK ('{result}')")

    # 篡改检测
    pkt2 = alice.seal("转账给Bob")
    ct_bytes = bytearray(base64.b64decode(pkt2["ct"]))
    ct_bytes[0] ^= 0xFF
    pkt2["ct"] = base64.b64encode(bytes(ct_bytes)).decode()
    ok, _ = bob.open(pkt2)
    assert not ok, "篡改消息应当被拒绝"
    print("  篡改检测: OK")

    # 重放检测
    pkt3 = alice.seal("第三条")
    bob.open(pkt3)
    ok, _ = bob.open(pkt3)
    assert not ok, "重放消息应当被拒绝"
    print("  重放检测: OK")
    print("✅ secure_protocol 全部自测通过")
