"""
================================================================
方案 3：HMAC 消息认证码 —— 防御会话劫持 / 消息篡改注入
================================================================
运行: python3 demos/defense3_hmac.py  (在项目根目录)

【攻击原理】
  TCP 会话劫持：攻击者在通信双方之间插入或篡改数据。
  仅靠加密不足以防篡改：攻击者即使看不懂密文，也可能通过
  翻转密文的某些位来破坏/操纵内容（比特翻转攻击）。

【防御原理】（工业界做法）
  HMAC = 基于密钥的哈希消息认证码。发送方用【共享密钥】给消息
  算一个认证标签 (tag)，附在消息后。接收方用同样密钥重算并比对：
  tag 一致 → 消息完整可信；tag 不符 → 篡改或伪造，立即丢弃。
  攻击者没有密钥，无法伪造正确的 tag。
  对应：TLS 的 MAC、IPsec 认证头、JWT 签名、API 请求签名。

本文件复用 src/crypto_utils.py 的 HMAC 函数。
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
from crypto_utils import compute_hmac, verify_hmac


def line(char='─', n=64):
    print(char * n)


def scenario_no_defense():
    line('═')
    print("场景一：没有 HMAC 认证  →  篡改攻击成功 ❌")
    line('═')

    original = "转账 100 元给 Bob"
    print(f"\n[1] Alice 发送消息: '{original}'")

    print("\n[2] ⚠️  Mallory 在传输途中篡改了消息...")
    tampered = original.replace("Bob", "Mallory")
    print(f"    篡改后变成: '{tampered}'")

    print("\n[3] Bob 没有任何方式检测消息是否被改过，直接执行:")
    print(f"    → 银行收到: '{tampered}'")
    print("    💀 攻击成功：钱被转给了 Mallory，且无人察觉\n")
    return tampered != original


def scenario_with_defense():
    line('═')
    print("场景二：启用 HMAC 认证  →  篡改被发现 ✅")
    line('═')

    shared_key = os.urandom(32)
    print(f"\n[0] Alice 和 Bob 共享一个密钥（攻击者不知道）")

    original = "转账 100 元给 Bob"
    tag = compute_hmac(shared_key, original.encode())
    print(f"\n[1] Alice 发送消息 + HMAC 标签:")
    print(f"    消息: '{original}'")
    print(f"    标签: {tag[:32]}...")

    print("\n[2] ⚠️  Mallory 篡改消息（但没有密钥，无法重算正确标签）:")
    tampered = original.replace("Bob", "Mallory")
    print(f"    篡改后消息: '{tampered}'")
    print(f"    标签仍是:   {tag[:32]}...  (Mallory 无法更新它)")

    print("\n[3] Bob 用共享密钥验证收到的消息和标签:")
    valid = verify_hmac(shared_key, tampered.encode(), tag)
    print(f"    → 标签验证通过？ {valid}")
    if not valid:
        print("    🛡️  防御成功：HMAC 不匹配，Bob 丢弃这条被篡改的消息")
    print()
    return not valid


def scenario_injection():
    line('═')
    print("附加演示：防止伪造消息注入")
    line('═')

    shared_key = os.urandom(32)
    print(f"\n[1] ⚠️  Mallory 想伪造一条消息，冒充 Alice:")
    fake_msg = "转账 9999 元给 Mallory"
    fake_tag = os.urandom(32).hex()
    print(f"    伪造消息: '{fake_msg}'")
    print(f"    瞎猜标签: {fake_tag[:32]}...")

    print("\n[2] Bob 验证:")
    valid = verify_hmac(shared_key, fake_msg.encode(), fake_tag)
    print(f"    → 标签验证通过？ {valid}")
    if not valid:
        print("    🛡️  防御成功：没有密钥就算不出正确标签，伪造消息被拒绝")
    print()
    return not valid


def scenario_legit():
    line('═')
    print("对照演示：合法消息能正常通过验证")
    line('═')

    shared_key = os.urandom(32)
    msg = "你好，这是一条正常消息"
    tag = compute_hmac(shared_key, msg.encode())

    print(f"\n[1] Alice 发送: '{msg}' + 正确标签")
    print("[2] Bob 验证（消息未被篡改）:")
    valid = verify_hmac(shared_key, msg.encode(), tag)
    print(f"    → 标签验证通过？ {valid}")
    if valid:
        print("    ✅ 合法消息正常接收，防御机制不影响正常通信")
    print()
    return valid


def main():
    print("\n")
    line('█')
    print("  方案 3 演示：HMAC 消息认证 vs 会话劫持/篡改")
    line('█')
    print()

    attack_succeeded = scenario_no_defense()
    tamper_blocked = scenario_with_defense()
    injection_blocked = scenario_injection()
    legit_passed = scenario_legit()

    line('═')
    print("总结")
    line('═')
    print(f"  无防御时，篡改攻击成功:      {'是 ❌' if attack_succeeded else '否'}")
    print(f"  有防御时，篡改被检测:        {'是 ✅' if tamper_blocked else '否'}")
    print(f"  伪造注入被拒绝:              {'是 ✅' if injection_blocked else '否'}")
    print(f"  合法消息正常通过:            {'是 ✅' if legit_passed else '否'}")
    print()
    print("  结论：HMAC 用共享密钥为消息生成认证标签，攻击者没有密钥，")
    print("        既无法篡改已有消息，也无法伪造新消息，保证完整性与真实性。")
    print("  工业界对应做法：TLS的MAC / IPsec认证头 / JWT签名 / API请求签名")
    line('═')
    print()


if __name__ == '__main__':
    main()
