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
- **三类攻击防御**：中间人 (MITM)、重放 (Replay)、会话劫持/篡改
- **整合安全协议**：把四重防护组合成一个 `SecureChannel`，对应 TLS/Signal 的核心设计
- **完整测试**：19 个 pytest 自动化测试 + 4 个交互式演示脚本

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
│   ├── crypto_utils.py        共享加密模块（RSA/AES/HMAC/指纹）
│   ├── secure_protocol.py     整合安全协议（SecureChannel 四重防护）
│   ├── server.py              聊天服务器（纯转发，看不到明文）
│   └── client.py              聊天客户端（含 tkinter GUI）
│
├── demos/                     攻击/防御演示（终端可视化）
│   ├── defense1_mitm.py       防中间人：公钥指纹验证
│   ├── defense2_replay.py     防重放：序列号+时间戳+Nonce
│   ├── defense3_hmac.py       防篡改：HMAC 认证
│   └── defense_all_in_one.py  四重防护整合演示
│
├── tests/                     自动化测试
│   └── test_defenses.py       19 个 pytest 测试用例
│
└── docs/                      文档
    ├── DESIGN.md              系统设计（可用于 Proposal）
    ├── DEFENSE_README.md      防御机制详解
    └── TEACHING_GUIDE.md      完整学习与复现指南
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
python3 demos/defense3_hmac.py        # 防篡改
python3 demos/defense_all_in_one.py   # 四重防护整合
```

### 3. 运行自动化测试（验证所有防御有效）

```bash
pytest tests/ -v
```

预期输出：`19 passed` ✅

### 4. 运行加密聊天（需要图形界面）

```bash
# 终端 1：启动服务器
python3 src/server.py

# 终端 2、3：各开一个客户端（输入不同昵称）
python3 src/client.py
python3 src/client.py
```

---

## 🛡️ 三类防御速览

| 攻击 | 防御机制 | 核心文件 | 工业界对应 |
|------|----------|----------|-----------|
| 中间人 (MITM) | SHA-256 公钥指纹 + 带外核对 | `crypto_utils.fingerprint()` | Signal安全码、SSH、HTTPS证书 |
| 重放 (Replay) | 序列号 + 时间戳 + Nonce | `secure_protocol.SecureChannel` | TLS序列号、Kerberos、API nonce |
| 会话劫持/篡改 | HMAC-SHA256 认证标签 | `crypto_utils.compute_hmac()` | TLS的MAC、IPsec、JWT签名 |

四者整合后同时保证信息安全的四大属性：**机密性、完整性、真实性、抗重放**。

---

## 📖 文档

- `docs/DESIGN.md` — 系统设计与架构（适合写进 Proposal）
- `docs/DEFENSE_README.md` — 每个防御机制的详细原理
- `docs/TEACHING_GUIDE.md` — 从零学习与复现项目的完整指南

---

## 🧪 测试覆盖

| 测试组 | 用例数 | 验证内容 |
|--------|--------|----------|
| MITM 防御 | 5 | 指纹的确定性、唯一性、能否识别偷换 |
| 重放防御 | 4 | 首次接受、重放拒绝、过期拒绝、乱序拒绝 |
| HMAC 防御 | 4 | 正确通过、篡改拒绝、伪造拒绝、错误密钥拒绝 |
| 整合协议 | 4 | 往返、比特翻转检测、伪造拒绝、连续消息 |
| 加密原语 | 2 | 混合加密往返、错误私钥失败 |

---

## ⚖️ 伦理声明

本项目所有"攻击"均为在本地隔离环境中的模拟演示，仅用于理解防御原理，
不针对任何真实网络或第三方系统。
