"""
crypto_utils.py — 共享加密工具模块
====================================
把项目里反复用到的加密函数集中在这里，避免每个文件各写一遍。
包含：RSA 密钥对、公钥指纹、混合加密(RSA+AES)、HMAC 认证。

依赖: cryptography
"""

import os       # 用于生成绝对不可预测的真随机数   
import hmac
import hashlib
import base64   # 乱码转文本

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ═══════════════════════════════════════════════
# 一、RSA 密钥相关
# ═══════════════════════════════════════════════

def generate_rsa_keypair(key_size: int = 2048):
    """生成 RSA 密钥对，返回 (私钥, 公钥)"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,    # 造锁的质数
        key_size=key_size,
    )
    return private_key, private_key.public_key()


def pubkey_to_pem(public_key) -> str:
    """公钥对象 → PEM 字符串（用于网络传输）"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def pem_to_pubkey(pem: str):
    """PEM 字符串 → 公钥对象"""
    return serialization.load_pem_public_key(pem.encode())


def pubkey_to_der(public_key) -> bytes:
    """公钥对象 → DER 字节（纯二进制格式，用于计算指纹）"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


# ═══════════════════════════════════════════════
# 二、公钥指纹（防 MITM）
# ═══════════════════════════════════════════════

def fingerprint(public_key) -> str:
    """
    计算公钥指纹：SHA-256 哈希取前16字节，格式化成易读形式。
    例如: A1B2 C3D4 E5F6 ...（类似 Signal 安全码 / SSH fingerprint）
    """
    # 利用 sha-256 把公钥的二进制转换为大写十六进制的指纹，便于双方辨认公钥是否改变
    digest = hashlib.sha256(pubkey_to_der(public_key)).hexdigest().upper()
    short = digest[:32]
    # 优化排列效果，最终效果类似 A1B2 C3D4 E5F6...
    return ' '.join(short[i:i + 4] for i in range(0, len(short), 4))    


# ═══════════════════════════════════════════════
# 三、混合加密：RSA 交换密钥 + AES-GCM 加密消息（保证机密性）
# ═══════════════════════════════════════════════

def encrypt_message(plaintext: str, recipient_pubkey) -> dict:
    """
    混合加密：
      ① 随机生成 AES-256 密钥
      ② 用接收方 RSA 公钥加密该 AES 密钥
      ③ 用 AES-GCM 加密消息明文
    返回可 JSON 序列化的字典。
    """
    aes_key = os.urandom(32)    # 真随机数的一次性 AES 快锁
    # 用接收方 RSA 公钥加密该 AES 密钥
    enc_aes_key = recipient_pubkey.encrypt(
        aes_key,
        # 填充随即乱码，彻底破坏任何数学规律
        padding.OAEP(   
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    nonce = os.urandom(12)      # Number Used Once（只用一次的随机数）
    aesgcm = AESGCM(aes_key)    # 激活加密器
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)    # 用 AES-GCM 加密消息明文

    return {
        "enc_key": base64.b64encode(enc_aes_key).decode(),
        "nonce":   base64.b64encode(nonce).decode(),
        "ct":      base64.b64encode(ciphertext).decode(),
    }


def decrypt_message(payload: dict, my_private_key) -> str:
    """
    解密混合加密的消息：
      ① 用 RSA 私钥解出 AES 密钥
      ② 用 AES-GCM 解出明文
    """
    # 用自己的 RSA 私钥去解密得到 AES 密钥
    aes_key = my_private_key.decrypt(
        base64.b64decode(payload["enc_key"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    nonce = base64.b64decode(payload["nonce"])
    ciphertext = base64.b64decode(payload["ct"])
    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, None).decode()


# ═══════════════════════════════════════════════
# 四、HMAC 消息认证（保证完整性与真实性，防篡改/伪造）
# ═══════════════════════════════════════════════

def compute_hmac(key: bytes, message: bytes) -> str:
    """用共享密钥计算消息的 HMAC-SHA256 标签"""
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_hmac(key: bytes, message: bytes, tag: str) -> bool:
    """
    验证 HMAC 标签是否正确。
    用 hmac.compare_digest 做恒定时间比较，防止时序攻击。
    """
    expected = compute_hmac(key, message)
    return hmac.compare_digest(expected, tag)


# ═══════════════════════════════════════════════
# 五、AES-GCM 直接加解密（已有共享密钥时使用）
# ═══════════════════════════════════════════════

def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """
    用 AES-256-GCM 加密，返回 (nonce, ciphertext)。

    aad（associated_data）会被 GCM 的认证标签覆盖但不加密：用来认证
    「需要明文可见、又不能被篡改」的元数据（如防重放的 seq/ts/nonce）。
    这样一个 GCM 标签即可同时保护正文与元数据，无需再单独算 HMAC。
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """用 AES-256-GCM 解密；aad 必须与加密时完全一致，否则认证失败抛异常"""
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


# 自测：直接运行此文件会做一次完整加解密验证
if __name__ == '__main__':
    print("crypto_utils 自测中...")
    priv, pub = generate_rsa_keypair()
    print(f"  公钥指纹: {fingerprint(pub)}")

    msg = "测试消息 Hello 🔐"
    payload = encrypt_message(msg, pub)
    decrypted = decrypt_message(payload, priv)
    assert decrypted == msg, "加解密不匹配！"
    print(f"  混合加密往返: OK ('{decrypted}')")

    key = os.urandom(32)
    tag = compute_hmac(key, b"data")
    assert verify_hmac(key, b"data", tag), "HMAC 验证失败！"
    assert not verify_hmac(key, b"tampered", tag), "HMAC 应拒绝篡改！"
    print("  HMAC 认证: OK")
    print("✅ crypto_utils 全部自测通过")
