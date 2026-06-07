"""
================================================================
方案 1：公钥指纹验证 —— 防御中间人攻击 (MITM)
================================================================
运行: python3 demos/defense1_mitm.py  (在项目根目录)

【攻击原理】
  Alice 和 Bob 交换公钥时，攻击者 Mallory 站在中间：
  截获双方的公钥并换成自己的。结果 Alice 以为在和 Bob 说话，
  实际所有消息都经过 Mallory，可被解密、偷看、篡改。

【防御原理】（工业界做法）
  公钥太长无法人工核对，于是计算 SHA-256 "指纹"（短哈希）。
  双方通过【带外渠道】（当面/电话/扫码）核对指纹。
  Mallory 偷换了公钥，指纹就对不上 —— 攻击被发现。
  对应：Signal 安全码、SSH fingerprint、HTTPS 证书校验。

本文件复用 src/crypto_utils.py 的加密函数。
"""

import sys
import os

# 把 src 目录加入导入路径，以便复用共享模块
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
from crypto_utils import generate_rsa_keypair, fingerprint


def line(char='─', n=64):
    print(char * n)


def scenario_no_defense():
    line('═')
    print("场景一：没有指纹验证  →  MITM 攻击成功 ❌")
    line('═')

    _, alice_pub = generate_rsa_keypair()
    _, bob_pub = generate_rsa_keypair()
    _, mallory_pub = generate_rsa_keypair()

    print("\n[1] Alice 想把公钥发给 Bob...")
    print(f"    Alice 真实公钥指纹: {fingerprint(alice_pub)}")

    print("\n[2] ⚠️  Mallory 拦截，把公钥换成自己的！")
    pubkey_bob_received = mallory_pub
    print(f"    Bob 实际收到的指纹: {fingerprint(pubkey_bob_received)}")

    print("\n[3] Bob 没核对指纹，直接信任收到的公钥。")
    print("    → Bob 用『Mallory的公钥』加密，以为发给 Alice")
    print("    → Mallory 能解密所有消息！")

    is_real = (fingerprint(pubkey_bob_received) == fingerprint(alice_pub))
    print(f"\n    [检测结果] 收到的公钥是 Alice 本人吗？ {is_real}")
    attack_succeeded = (not is_real)
    print("    💀 攻击成功：Bob 被骗，通信已被监听\n")
    return attack_succeeded


def scenario_with_defense():
    line('═')
    print("场景二：启用指纹验证  →  MITM 攻击被发现 ✅")
    line('═')

    _, alice_pub = generate_rsa_keypair()
    _, bob_pub = generate_rsa_keypair()
    _, mallory_pub = generate_rsa_keypair()

    alice_true_fingerprint = fingerprint(alice_pub)
    print(f"\n[1] Alice 当面告诉 Bob 真实指纹（带外渠道）:")
    print(f"    『{alice_true_fingerprint}』")

    print("\n[2] ⚠️  Mallory 同样偷换了公钥...")
    received_fingerprint = fingerprint(mallory_pub)
    print(f"    Bob 收到的公钥指纹: {received_fingerprint}")

    print("\n[3] Bob 核对指纹:")
    print(f"    Alice 当面给的: {alice_true_fingerprint}")
    print(f"    网络上收到的:   {received_fingerprint}")

    match = (received_fingerprint == alice_true_fingerprint)
    print(f"\n    [检测结果] 两个指纹一致吗？ {match}")
    if not match:
        print("    🛡️  防御成功：指纹不匹配！Bob 拒绝连接，攻击被挫败")
    print()
    return match


def main():
    print("\n")
    line('█')
    print("  方案 1 演示：公钥指纹验证 vs 中间人攻击 (MITM)")
    line('█')
    print()

    attack_succeeded = scenario_no_defense()
    defense_worked = scenario_with_defense()

    line('═')
    print("总结")
    line('═')
    print(f"  无防御时，攻击是否成功:  {'是 ❌' if attack_succeeded else '否'}")
    print(f"  有防御时，攻击是否被挡:  {'是 ✅' if not defense_worked else '否'}")
    print()
    print("  结论：通过带外核对公钥指纹，可有效识别中间人偷换公钥的攻击。")
    print("  工业界对应做法：Signal安全码 / SSH fingerprint / HTTPS证书链")
    line('═')
    print()


if __name__ == '__main__':
    main()
