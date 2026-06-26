"""
End-to-End Encrypted Chat Demo
==========================================
server.py  ·  运行方式: python client.py

服务器只负责「转发」消息，无法解密内容（端到端加密的核心）。
支持多房间：客户端连接时告知用户名，服务器广播给同房间其他人。
"""

import socket
import threading
import json

# 带长度前缀的消息收发（防粘包）复用共享网络模块
# 兼容两种导入方式：作为包导入 或 直接运行
try:
    from .net_utils import send_msg, recv_msg
except ImportError:
    from net_utils import send_msg, recv_msg

# 绑定到本机所有网络接口
HOST = '0.0.0.0'
PORT = 9999


# ─────────────────────────────────────────────
# 服务器核心逻辑
# ─────────────────────────────────────────────

# clients = { conn: {"name": str, "pubkey": str} }
clients: dict = {}
clients_lock = threading.Lock()


def name_taken(clients_dict: dict, name: str) -> bool:
    """该昵称是否已被占用（注册时的重名检查；昵称是点对点路由的键，不能重复）"""
    return any(info["name"] == name for info in clients_dict.values())


def broadcast(sender_conn, message: dict):
    """将消息广播给除发送者外的所有客户端"""
    data = json.dumps(message, ensure_ascii=False).encode()
    # 先在锁里只做快照、出锁再发，防止握锁发导致其它队列不必要的等待
    with clients_lock:
        targets = [c for c in clients if c != sender_conn]
    # 广播发送消息，因为网络很脆弱，发不通就跳过
    for conn in targets:
        try:
            send_msg(conn, data)
        except Exception:
            pass


def broadcast_user_list():
    """广播当前在线用户列表（含公钥），供客户端做密钥交换"""
    with clients_lock:
        user_list = [
            {"name": info["name"], "pubkey": info["pubkey"]}
            for info in clients.values()
        ]
    msg = {"type": "user_list", "users": user_list}
    data = json.dumps(msg, ensure_ascii=False).encode()
    with clients_lock:
        all_conns = list(clients.keys())
    for conn in all_conns:
        try:
            send_msg(conn, data)
        except Exception:
            pass


def handle_client(conn: socket.socket, addr):
    """
    负责管理单个客户端从上线到下线的完整生命周期。
    
    工作流程：
    1. 接收并验证客户端的注册信息（用户名 + RSA公钥），将其登记入库。
    2. 开启死循环，持续监听该客户端发来的消息，并根据收件人地址进行私聊或群聊的路由转发。
    3. 无论正常退出还是网络异常断开，负责清理该用户的在线状态，并通知全服。
    """
    print(f"[+] 新连接: {addr}")
    name = None
    try:
        # ── 第一步：接收注册包（用户名 + RSA公钥）──
        raw = recv_msg(conn)
        if raw is None:
            return
        reg = json.loads(raw.decode())
        assert reg["type"] == "register"    # 简单的格式自检
        req_name = reg["name"]
        pubkey_pem = reg["pubkey"]   # PEM 字符串

        # 原子 check-and-insert：重名直接拒绝（避免两个同名客户端同时通过检查）
        with clients_lock:
            taken = name_taken(clients, req_name)
            if not taken:
                clients[conn] = {"name": req_name, "pubkey": pubkey_pem}
        if taken:
            send_msg(conn, json.dumps(
                {"type": "register_rejected", "reason": "昵称已被占用"},
                ensure_ascii=False).encode())
            return   # name 仍为 None → finally 不会广播假的「X 离开了聊天室」

        name = req_name   # 只有成功注册后才赋值（维持不变量：name 非空 ⟺ 已注册）
        print(f"[+] 用户注册: {name}")

        # 通知所有人更新用户列表（含新用户公钥）
        broadcast_user_list()

        # 广播系统消息："xxx 加入了聊天室"
        broadcast(conn, {
            "type": "system",
            "text": f"🔐 {name} 加入了聊天室"
        })

        # ── 第二步：持续转发消息 ──
        while True:
            raw = recv_msg(conn)
            if raw is None:
                break
            msg = json.loads(raw.decode())

            # 服务器只看 type 和 to，不看加密内容（E2E 固有边界）；定向转发 chat、handshake 与 handshake_ack
            if msg.get("type") in ("chat", "handshake", "handshake_ack"):
                target_name = msg.get("to")          # 点对点目标，不存在 to 标签则为 None（群聊）
                # 找到目标连接并单独发送，或广播（群聊）
                with clients_lock:
                    targets = {
                        c: info for c, info in clients.items()
                        if c != conn and (
                            target_name is None or info["name"] == target_name
                        )
                    }
                # 服务器原封不动重新序列化转发
                data_out = json.dumps(msg, ensure_ascii=False).encode()
                for c in targets:
                    try:
                        send_msg(c, data_out)
                    except Exception:
                        pass

    except Exception as e:
        print(f"[!] 异常 ({name or addr}): {e}")
    # ── 第三步：处理离线善后，更新名单并通知全服 ——
    finally:
        with clients_lock:
            clients.pop(conn, None)
        conn.close()
        if name:
            print(f"[-] 用户离线: {name}")
            broadcast_user_list()
            broadcast(None, {
                "type": "system",
                "text": f"👋 {name} 离开了聊天室"
            })


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # IPv4 地址 + TCP 流
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)    # 地址可复用，可立即重用端口
    server.bind((HOST, PORT))
    server.listen(10)   # 转成监听 socket(服务器角色)
    server.settimeout(1.0)     # 每次最多阻塞 1 秒
    print(f"[*] 服务器启动，监听 {HOST}:{PORT}")
    print("[*] 等待客户端连接... (Ctrl+C 退出)\n")

    try:
        while True:
            try:
                conn, addr = server.accept()    # Socket API
            except socket.timeout:   # 1 秒没人连就抛异常，吞掉它继续循环
                continue
            # 创建线程，执行 handle_client(conn, addr)，开启守护线程（线程跟随主线程结束而结束）
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[*] 服务器关闭")
    finally:
        server.close()


if __name__ == '__main__':
    main()
