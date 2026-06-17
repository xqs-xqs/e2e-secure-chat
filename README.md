<div align="center">

# 🔐 E2E Secure Chat — 端到端加密聊天与 TCP/IP 攻击防御

<!-- Badges -->
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![pytest](https://img.shields.io/badge/tested%20with-pytest-0A9EDC?logo=pytest&logoColor=white) ![Crypto](https://img.shields.io/badge/crypto-RSA%20%2B%20AES--GCM%20%2B%20HMAC-orange) ![License](https://img.shields.io/badge/license-MIT-blue)



>
> 一个端到端加密的聊天系统，并针对三类常见 TCP/IP 攻击实现了专门的防御机制，附带演示脚本和自动化测试。

中文 | [English](README_EN.md)

</div>

---

## ✨ 项目亮点

- **端到端加密聊天**：RSA-2048 密钥交换 + AES-256-GCM 消息加密，服务器无法读取明文
- **真正接进聊天的安全会话**：每对用户经**握手**协商共享密钥，所有消息走 `SecureChannel`（`secure_session.py`），聊天层具备防重放与完整性保护
- **客户端指纹硬门禁**：必须先带外核对**安全码**（公钥指纹）才会建立会话/允许发送，防中间人
- **AEAD 一次认证**：把防重放元数据 (seq/ts/nonce) 放进 AES-GCM 的 `associated_data`，单个标签同时认证正文与元数据——无需再单独算 HMAC（参考 TLS 1.3）
- **完整测试**：31 个 pytest 自动化测试 + 4 个交互式演示脚本

---

## 📁 项目结构

```
e2e-secure-chat/
├── README.md                  本文件（中文）
├── README_EN.md               英文版 README
├── requirements.txt           依赖清单
├── .gitignore
│
├── src/                       核心源代码
│   ├── crypto_utils.py        共享加密模块（RSA/AES-GCM/HMAC/指纹）
│   ├── secure_protocol.py     安全消息封装（SecureChannel，AEAD + 抗重放）
│   ├── secure_session.py      每对端会话管理（握手 + 指纹门禁）★接进聊天的关键
│   ├── net_utils.py           带长度前缀的网络收发（防粘包）
│   ├── server.py              聊天服务器（纯转发，看不到明文）
│   └── client.py              聊天客户端（含 tkinter GUI + 安全码核对）
│
├── demos/                     攻击/防御演示（终端可视化）
│   ├── defense1_mitm.py       防中间人：公钥指纹验证
│   ├── defense2_replay.py     防重放：序列号+时间戳+Nonce
│   ├── defense3_hmac.py       HMAC 认证（独立教学原语）
│   └── defense_all_in_one.py  整合协议演示（AEAD + 抗重放）
│
├── tests/                     自动化测试
│   ├── test_defenses.py       防御原语与 SecureChannel（21 例）
│   ├── test_session.py        握手/指纹/会话层（7 例）
│   └── test_server.py         服务器重名检查（3 例）
│
└── docs/                      文档
    ├── DESIGN.md              系统设计（可用于 Proposal）
    └── DEFENSE_README.md      防御机制详解
```

---

## 🚀 快速开始

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 运行防御演示（最简单，先看这个）

每个脚本独立运行，先展示"攻击成功"，再展示"防御成功"：

```bash
python3 demos/defense1_mitm.py        # 防中间人
python3 demos/defense2_replay.py      # 防重放
python3 demos/defense3_hmac.py        # HMAC 认证
python3 demos/defense_all_in_one.py   # 整合协议（AEAD + 抗重放）
```

### 3. 运行自动化测试（验证所有防御有效）

```bash
pytest tests/ -v
```

预期输出：`31 passed` ✅

### 4. 运行加密聊天（需要图形界面）

```bash
# 终端 1：启动服务器
python3 src/server.py

# 终端 2、3：各开一个客户端（输入不同昵称）
python3 src/client.py
python3 src/client.py
```

> 🔑 **安全码核对（防中间人，必做一步）**：在每个客户端左下角的「安全码 / Safety code」
> 面板里，**带外**比对你和对方看到的安全码是否一致，一致后点「✔ 标记已验证」。
> 双方都验证后会自动握手建立安全会话（用户名字典序较小的一方发起），状态由
> `❓ → ✅ → 🔒`。**未建立会话前无法发送消息**——这正是防中间人的演示点。

---

## 🛡️ 三类防御速览

| 攻击 | 防御机制 | 核心文件 | 工业界对应 |
|------|----------|----------|-----------|
| 中间人 (MITM) | SHA-256 公钥指纹 + 客户端带外核对硬门禁 | `crypto_utils.fingerprint()` + `secure_session.py` | Signal安全码、SSH、HTTPS证书 |
| 重放 (Replay) | 序列号 + 时间戳 + Nonce（窗口内有界） | `secure_protocol.SecureChannel` | TLS序列号、Kerberos、API nonce |
| 会话劫持/篡改 | AES-GCM(AEAD)，meta 入 AAD 一并认证 | `secure_protocol.SecureChannel` | TLS 1.3 记录层、IPsec |

整合后同时保证信息安全的四大属性：**机密性、完整性、真实性、抗重放**——分别由
公钥指纹 + AES-GCM(AAD) + 序列号/时间戳/Nonce 共同提供。

> ℹ️ **关于 HMAC**：AES-GCM 本身是 AEAD，已认证密文，故协议不再单独算 HMAC（把
> meta 放进 AAD 即可一并认证）。HMAC 作为独立教学原语仍保留在 `crypto_utils` 和
> `demos/defense3_hmac.py`。
>
> ⚠️ **本实现为教学最小版**：每对用户用**单一共享会话密钥**、握手本身未签名，因此
> 理论上存在「服务器把你自己的消息反射回放给你」等弱点。生产级做法可加 ECDH 前向
> 保密、收发双向密钥、握手签名——见 `docs/DESIGN.md` 的"未来改进"。

---

## 📖 文档

- `docs/DESIGN.md` — 系统设计与架构（适合写进 Proposal）
- `docs/DEFENSE_README.md` — 每个防御机制的详细原理

---

## 🧪 测试覆盖

| 测试组 | 用例数 | 验证内容 |
|--------|--------|----------|
| MITM 防御 | 5 | 指纹的确定性、唯一性、能否识别偷换 |
| 重放防御 | 5 | 首次接受、重放拒绝、过期拒绝、乱序拒绝、nonce 集合有界 |
| HMAC 防御 | 4 | 正确通过、篡改拒绝、伪造拒绝、错误密钥拒绝（独立教学原语）|
| 整合协议 | 5 | 往返、密文篡改、**元数据篡改 (AAD)**、伪造拒绝、连续消息 |
| 加密原语 | 2 | 混合加密往返、错误私钥失败 |
| 会话/握手 | 7 | 握手共享密钥、双向收发、重放、指纹不匹配、硬门禁、公钥变更清状态 |
| 服务器 | 3 | 重名检查（空/占用/异名）|

合计 **31 passed** ✅

---

## ⚖️ 伦理声明

本项目所有"攻击"均为在本地隔离环境中的模拟演示，仅用于理解防御原理，
不针对任何真实网络或第三方系统。
