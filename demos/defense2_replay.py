"""
================================================================
方案 2：序列号 + 时间戳 + Nonce —— 防御重放攻击 (Replay Attack)
================================================================
运行: python3 defense2_replay.py

【攻击原理】
  即使消息是加密的，攻击者看不懂内容，但他可以：
    - 截获一条加密消息（比如"转账100元"的密文）
    - 原封不动地【反复重发】这条密文
  接收方解密后会以为是新消息，于是"转账"被执行了很多次。
  注意：攻击者全程不需要解密，只是"复读"。

【防御原理】（工业界做法）
  给每条消息加上三道"防伪标记"：
    1. 序列号 (seq)   —— 每条消息编号递增，收到旧编号就丢弃
    2. 时间戳 (ts)    —— 消息有"保质期"，过期的丢弃
    3. Nonce (随机数) —— 每条消息一个唯一随机值，见过的就丢弃
  这三者组合，让每条消息都"只能用一次"。
  （TLS 用序列号，Kerberos 用时间戳，很多 API 用 Nonce）
"""

import time
import os
import json
import hashlib


# ─────────────────────────────────────────────
# 发送方：构造带防重放标记的消息
# ─────────────────────────────────────────────

class Sender:
    def __init__(self):
        self.seq = 0   # 序列号从 0 开始递增

    def make_message(self, content: str) -> dict:
        self.seq += 1
        msg = {
            "seq":   self.seq,                       # 序列号
            "ts":    time.time(),                    # 时间戳
            "nonce": os.urandom(8).hex(),            # 随机数
            "data":  content,                        # 消息内容（真实场景这里是密文）
        }
        return msg


# ─────────────────────────────────────────────
# 接收方：带防重放检查的接收逻辑
# ─────────────────────────────────────────────

class Receiver:
    def __init__(self, window_seconds=30):
        self.last_seq = 0           # 记录已处理的最大序列号
        self.seen_nonces = set()    # 记录见过的所有 nonce
        self.window = window_seconds  # 时间窗口（秒）

    def accept(self, msg: dict) -> tuple[bool, str]:
        """
        检查一条消息是否合法。
        返回 (是否接受, 原因)
        """
        now = time.time()

        # 检查 1：时间戳是否过期
        age = now - msg["ts"]
        if age > self.window:
            return False, f"消息过期（{age:.1f}秒前，超过{self.window}秒窗口）"

        # 检查 2：nonce 是否重复出现
        if msg["nonce"] in self.seen_nonces:
            return False, "Nonce 重复（这条消息之前收到过）"

        # 检查 3：序列号是否倒退或重复
        if msg["seq"] <= self.last_seq:
            return False, f"序列号倒退（收到 {msg['seq']}，已处理到 {self.last_seq}）"

        # 全部通过 → 接受，并更新状态
        self.seen_nonces.add(msg["nonce"])
        self.last_seq = msg["seq"]
        return True, "合法新消息"


def line(char='─', n=64):
    print(char * n)


# ─────────────────────────────────────────────
# 场景一：没有防御 —— 重放攻击成功
# ─────────────────────────────────────────────

def scenario_no_defense():
    line('═')
    print("场景一：没有防重放检查  →  重放攻击成功 ❌")
    line('═')

    sender = Sender()
    msg = sender.make_message("转账 100 元给 Mallory")
    print(f"\n[1] Alice 发送一条消息: '{msg['data']}'")
    print(f"    (seq={msg['seq']}, nonce={msg['nonce'][:8]}...)")

    print("\n[2] ⚠️  Mallory 截获密文，反复重发 3 次...")
    executed = 0
    for i in range(3):
        # 没有检查，照单全收
        print(f"    第 {i+1} 次收到 → 银行执行转账 💸")
        executed += 1

    print(f"\n    [结果] 转账被执行了 {executed} 次（应该只有 1 次！）")
    print("    💀 攻击成功：一条消息被重放，造成重复转账\n")
    return executed > 1


# ─────────────────────────────────────────────
# 场景二：启用防御 —— 重放攻击被拦截
# ─────────────────────────────────────────────

def scenario_with_defense():
    line('═')
    print("场景二：启用防重放检查  →  重放攻击被拦截 ✅")
    line('═')

    sender = Sender()
    receiver = Receiver(window_seconds=30)

    msg = sender.make_message("转账 100 元给 Mallory")
    print(f"\n[1] Alice 发送一条消息: '{msg['data']}'")
    print(f"    (seq={msg['seq']}, nonce={msg['nonce'][:8]}...)")

    print("\n[2] 接收方第一次收到（正常）:")
    ok, reason = receiver.accept(msg)
    print(f"    → 接受？ {ok}  ({reason})")
    if ok:
        print("    ✅ 转账执行 1 次")

    print("\n[3] ⚠️  Mallory 截获后，重发同一条消息 2 次:")
    blocked = 0
    for i in range(2):
        ok, reason = receiver.accept(msg)   # 同一个 msg 对象，nonce/seq 都一样
        status = "接受" if ok else "拒绝 🛡️"
        print(f"    第 {i+1} 次重放 → {status}  ({reason})")
        if not ok:
            blocked += 1

    print(f"\n    [结果] {blocked} 次重放全部被拦截，转账只执行了 1 次")
    print("    🛡️  防御成功：重复的消息被识别并丢弃\n")
    return blocked == 2


# ─────────────────────────────────────────────
# 附加演示：时间戳过期检查
# ─────────────────────────────────────────────

def scenario_expired():
    line('═')
    print("附加演示：时间戳过期检查（防止『延迟重放』）")
    line('═')

    receiver = Receiver(window_seconds=2)   # 窗口设为2秒便于演示

    # 手动构造一条"很久以前"的消息
    old_msg = {
        "seq": 1,
        "ts": time.time() - 10,    # 10秒前的消息
        "nonce": os.urandom(8).hex(),
        "data": "旧消息",
    }
    print(f"\n[1] 收到一条 10 秒前的消息（窗口只有 2 秒）")
    ok, reason = receiver.accept(old_msg)
    print(f"    → 接受？ {ok}  ({reason})")
    print("    🛡️  过期消息被拒绝，攻击者无法用很久以前截获的消息攻击\n")
    return not ok


# ─────────────────────────────────────────────
# 主流程
# ─────────────────────────────────────────────

def main():
    print("\n")
    line('█')
    print("  方案 2 演示：序列号+时间戳+Nonce vs 重放攻击")
    line('█')
    print()

    attack_succeeded = scenario_no_defense()
    defense_worked   = scenario_with_defense()
    expiry_worked    = scenario_expired()

    line('═')
    print("总结")
    line('═')
    print(f"  无防御时，重放攻击成功:    {'是 ❌' if attack_succeeded else '否'}")
    print(f"  有防御时，重放被拦截:      {'是 ✅' if defense_worked else '否'}")
    print(f"  过期消息被正确拒绝:        {'是 ✅' if expiry_worked else '否'}")
    print()
    print("  结论：序列号防止旧消息重发，时间戳限制有效期，")
    print("        Nonce 保证每条消息全局唯一，三者组合彻底封死重放攻击。")
    print("  工业界对应做法：")
    print("    • TLS 记录层的序列号")
    print("    • Kerberos 票据的时间戳")
    print("    • OAuth / API 请求的 nonce 防重放")
    line('═')
    print()


if __name__ == '__main__':
    main()
