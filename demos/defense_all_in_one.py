"""
================================================================
整合演示：安全消息封装协议（AEAD 版）
================================================================
运行: python3 demos/defense_all_in_one.py  (在项目根目录)

演示 SecureChannel 如何同时抵御篡改、重放、伪造三类攻击，
并保证正常消息可用。复用 src/secure_protocol.py。

注：本协议用 AES-GCM(AEAD) 一次认证——把防重放元数据 (seq/ts/nonce)
作为 GCM 的 associated_data 一并认证，因此不再需要单独的 HMAC
（HMAC 作为独立教学原语仍保留在 crypto_utils + demos/defense3_hmac.py）。
"""

import sys
import os
import time
import base64

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
from secure_protocol import SecureChannel, derive_keys


def line(char='─', n=64):
    print(char * n)


def main():
    print("\n")
    line('█')
    print("  整合演示：安全消息封装协议（AEAD 版）")
    line('█')

    key = derive_keys()
    alice = SecureChannel(key)
    bob = SecureChannel(key)

    # 测试 1：正常通信
    print("\n")
    line('═')
    print("测试 1：正常加密通信（应当成功）")
    line('═')
    pkt = alice.seal("你好 Bob，这是一条机密消息")
    print(f"\n  Alice 发送（密文）: ct={pkt['ct'][:24]}...")
    print(f"  附带元数据: seq={pkt['meta']['seq']}, nonce={pkt['meta']['nonce']}")
    ok, result = bob.open(pkt)
    print(f"\n  Bob 接收结果: {'✅ 成功' if ok else '失败'}")
    print(f"  解密内容: '{result}'")

    # 测试 2：篡改密文
    print("\n")
    line('═')
    print("测试 2：Mallory 篡改密文（应被 AEAD 认证拦截）")
    line('═')
    pkt2 = alice.seal("转账 100 元给 Bob")
    print(f"\n  Alice 发送 seq={pkt2['meta']['seq']}")
    tampered = dict(pkt2)
    ct_bytes = bytearray(base64.b64decode(pkt2["ct"]))
    ct_bytes[0] ^= 0xFF
    tampered["ct"] = base64.b64encode(bytes(ct_bytes)).decode()
    print("  ⚠️  Mallory 翻转了密文的一个字节")
    ok, result = bob.open(tampered)
    print(f"\n  Bob 接收结果: {'成功' if ok else '🛡️ 拦截'}")
    print(f"  原因: {result}")

    # 测试 3：篡改元数据（AAD 的价值：连密文之外的 seq/ts/nonce 也认证）
    print("\n")
    line('═')
    print("测试 3：Mallory 篡改防重放元数据（应被 AAD 认证拦截）")
    line('═')
    pkt3 = alice.seal("普通消息")
    forged_meta = dict(pkt3)
    forged_meta["meta"] = dict(pkt3["meta"], seq=999)   # 偷改序列号
    print("  ⚠️  Mallory 把 seq 改成了 999（想绕过重放检查）")
    ok, result = bob.open(forged_meta)
    print(f"\n  Bob 接收结果: {'成功' if ok else '🛡️ 拦截'}")
    print(f"  原因: {result}")

    # 测试 4：重放
    print("\n")
    line('═')
    print("测试 4：Mallory 重放旧消息（应被序列号/Nonce 拦截）")
    line('═')
    pkt4 = alice.seal("正常的第四条消息")
    print(f"\n  Alice 发送 seq={pkt4['meta']['seq']}")
    ok1, _ = bob.open(pkt4)
    print(f"  Bob 第一次接收: {'✅ 成功' if ok1 else '失败'}")
    print("  ⚠️  Mallory 把同一条消息再发一次...")
    ok2, result = bob.open(pkt4)
    print(f"  Bob 第二次接收: {'成功' if ok2 else '🛡️ 拦截'}")
    print(f"  原因: {result}")

    # 测试 5：伪造
    print("\n")
    line('═')
    print("测试 5：Mallory 伪造消息（没有密钥，应被 AEAD 认证拦截）")
    line('═')
    fake = {
        "meta": {"seq": 99, "ts": time.time(), "nonce": os.urandom(8).hex()},
        "nonce_aes": base64.b64encode(os.urandom(12)).decode(),
        "ct": base64.b64encode(os.urandom(32)).decode(),
    }
    print("\n  ⚠️  Mallory 伪造了一条消息（没有会话密钥，算不出有效认证标签）")
    ok, result = bob.open(fake)
    print(f"\n  Bob 接收结果: {'成功' if ok else '🛡️ 拦截'}")
    print(f"  原因: {result}")

    # 总结
    print("\n")
    line('═')
    print("总结：AEAD + 抗重放协同工作")
    line('═')
    print("  ✅ 测试1 正常消息    → 成功解密")
    print("  🛡️ 测试2 篡改密文    → AEAD 认证拦截")
    print("  🛡️ 测试3 篡改元数据  → AAD 认证拦截")
    print("  🛡️ 测试4 重放消息    → 序列号/Nonce 拦截")
    print("  🛡️ 测试5 伪造注入    → AEAD 认证拦截")
    print()
    print("  这个协议同时保证：")
    print("    • 机密性 (AES-GCM) • 完整性 (AES-GCM)")
    print("    • 真实性 (AES-GCM + 指纹) • 抗重放 (序列号+时间戳+Nonce)")
    print("  把 meta 放进 AES-GCM 的 AAD，一个认证标签即覆盖正文与元数据，")
    print("  无需再单独算 HMAC——这正是 TLS 1.3 记录层的设计。")
    line('═')
    print()


if __name__ == '__main__':
    main()
