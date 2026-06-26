"""
End-to-End Encrypted Chat Demo
==========================================
client.py  ·  运行方式: python client.py

加密流程（端到端）：
  1. 启动时生成 RSA-2048 密钥对
  2. 将公钥发送给服务器（服务器广播给所有人）
  3. 发消息前：用对方的RSA公钥加密一个随机AES密钥
  4. 用AES-GCM加密消息正文
  5. 将「加密的AES密钥 + 加密的消息」打包发出
  服务器全程看不到明文内容。
"""

import tkinter as tk
from tkinter import scrolledtext, messagebox, simpledialog
import threading
import socket
import json
from datetime import datetime

SERVER_HOST = '127.0.0.1'
SERVER_PORT = 9999

# ─────────────────────────────────────────────
# 网络工具：复用共享模块 net_utils（带长度前缀，防粘包）
# ─────────────────────────────────────────────
from net_utils import send_msg, recv_msg


# ─────────────────────────────────────────────
# 加密 & 安全会话：复用项目共享模块
# ─────────────────────────────────────────────
from crypto_utils import generate_rsa_keypair, pubkey_to_pem
from secure_session import SessionManager, KEY_CHANGED

# ─────────────────────────────────────────────
# GUI 主窗口
# ─────────────────────────────────────────────

class ChatApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("🔐 E2E Encrypted Chat — COMP5355 Demo")
        self.geometry("860x600")
        self.minsize(700, 500)
        self.configure(bg="#0f1117")

        # 密钥 & 连接状态
        self.private_key = None
        self.public_key  = None
        self.sock        = None
        self.my_name     = ""
        self.sessions    = None       # SessionManager（连接后创建）
        self.selected_peer_name = None  # None = 广播
        self._rejecting  = False      # 注册被拒标志（幂等抑制断线提示）
        self._row_peers  = [None]     # 侧栏行号 → 对端名（0=广播）

        self._build_ui()
        self._init_crypto()

    # ── 初始化加密密钥 ──────────────────────────

    def _init_crypto(self):
        self._log_system("⏳ 正在生成 RSA-2048 密钥对...")
        self.update()
        self.private_key, self.public_key = generate_rsa_keypair()
        self._log_system("✅ 密钥对生成完毕，可以连接服务器")

    # ── 构建界面 ────────────────────────────────

    def _build_ui(self):
        # 颜色定义
        BG       = "#0f1117"
        PANEL    = "#1a1d27"
        ACCENT   = "#00d4aa"
        TEXT     = "#e2e8f0"
        MUTED    = "#4a5568"
        INPUT_BG = "#252836"

        # ── 顶部标题栏 ──
        header = tk.Frame(self, bg=PANEL, pady=10)
        header.pack(fill=tk.X)
        tk.Label(header, text="🔐  E2E Encrypted Chat",
                 font=("Courier New", 15, "bold"),
                 fg=ACCENT, bg=PANEL).pack(side=tk.LEFT, padx=16)
        self.status_lbl = tk.Label(header, text="● 未连接",
                                   font=("Courier New", 10),
                                   fg="#e53e3e", bg=PANEL)
        self.status_lbl.pack(side=tk.RIGHT, padx=16)

        # ── 主体区域 ──
        body = tk.Frame(self, bg=BG)
        body.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

        # ── 左侧：用户列表 + 安全码核对 ──
        sidebar = tk.Frame(body, bg=PANEL, width=210)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)

        tk.Label(sidebar, text="在线用户", font=("Courier New", 10, "bold"),
                 fg=MUTED, bg=PANEL).pack(pady=(14, 4), padx=12, anchor="w")

        # 安全码（公钥指纹）核对面板 —— 防中间人的带外核对入口（底部）
        fp_panel = tk.Frame(sidebar, bg=PANEL)
        fp_panel.pack(side=tk.BOTTOM, fill=tk.X, padx=10, pady=(4, 12))
        tk.Label(fp_panel, text="🔑 安全码 / Safety code",
                 font=("Courier New", 9, "bold"), fg=MUTED, bg=PANEL).pack(anchor="w")
        self.fp_label = tk.Label(fp_panel, text="（选择一个用户查看）",
                                 font=("Courier New", 9), fg=ACCENT, bg=PANEL,
                                 justify=tk.LEFT, wraplength=185)
        self.fp_label.pack(anchor="w", pady=(2, 0))
        self.verify_btn = tk.Button(
            fp_panel, text="✔ 标记已验证", bg="#2d3748", fg=TEXT,
            font=("Courier New", 9, "bold"), relief=tk.FLAT, padx=10, pady=4,
            activebackground="#4a5568", cursor="hand2",
            command=self._verify_selected, state=tk.DISABLED)
        self.verify_btn.pack(anchor="w", pady=(6, 0))

        self.user_listbox = tk.Listbox(
            sidebar, bg=PANEL, fg=TEXT, selectbackground=ACCENT,
            selectforeground="#000", font=("Courier New", 10),
            relief=tk.FLAT, highlightthickness=0, borderwidth=0,
            activestyle="none"
        )
        self.user_listbox.pack(fill=tk.BOTH, expand=True, padx=8, pady=4)
        self.user_listbox.insert(tk.END, "📢 广播给所有人")
        self.user_listbox.bind("<<ListboxSelect>>", self._on_user_select)

        # ── 右侧：聊天区 ──
        chat_area = tk.Frame(body, bg=BG)
        chat_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # 聊天记录
        self.chat_box = scrolledtext.ScrolledText(
            chat_area,
            bg=BG, fg=TEXT,
            font=("Courier New", 11),
            wrap=tk.WORD,
            state=tk.DISABLED,
            relief=tk.FLAT,
            borderwidth=0,
            padx=14, pady=10,
        )
        self.chat_box.pack(fill=tk.BOTH, expand=True, padx=0, pady=(4, 0))

        # 颜色 tag
        self.chat_box.tag_config("system",  foreground="#718096", font=("Courier New", 10, "italic"))
        self.chat_box.tag_config("me",      foreground=ACCENT,   font=("Courier New", 11, "bold"))
        self.chat_box.tag_config("other",   foreground="#63b3ed", font=("Courier New", 11, "bold"))
        self.chat_box.tag_config("body",    foreground=TEXT)
        self.chat_box.tag_config("debug",   foreground="#f6ad55", font=("Courier New", 9))

        # 分隔线
        tk.Frame(chat_area, bg=MUTED, height=1).pack(fill=tk.X, padx=12)

        # ── 输入栏 ──
        input_frame = tk.Frame(chat_area, bg=PANEL, pady=10)
        input_frame.pack(fill=tk.X, padx=0)

        self.input_entry = tk.Entry(
            input_frame,
            bg=INPUT_BG, fg=TEXT,
            font=("Courier New", 12),
            relief=tk.FLAT,
            insertbackground=ACCENT,
            highlightthickness=1,
            highlightcolor=ACCENT,
            highlightbackground=MUTED,
        )
        self.input_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(14, 8), ipady=7)
        self.input_entry.bind("<Return>", lambda e: self._send_message())
        self.input_entry.configure(state=tk.DISABLED)

        self.send_btn = tk.Button(
            input_frame, text="发送 ▶",
            bg=ACCENT, fg="#000",
            font=("Courier New", 11, "bold"),
            relief=tk.FLAT, padx=16, pady=6,
            activebackground="#00b894",
            cursor="hand2",
            command=self._send_message,
            state=tk.DISABLED,
        )
        self.send_btn.pack(side=tk.LEFT, padx=(0, 14))

        # ── 底部连接栏 ──
        conn_bar = tk.Frame(self, bg=PANEL, pady=8)
        conn_bar.pack(fill=tk.X)

        tk.Label(conn_bar, text="服务器:", fg=MUTED,
                 bg=PANEL, font=("Courier New", 10)).pack(side=tk.LEFT, padx=(14, 4))
        self.host_entry = tk.Entry(conn_bar, bg="#252836", fg=TEXT,
                                   font=("Courier New", 10), width=16,
                                   relief=tk.FLAT, highlightthickness=1,
                                   highlightcolor="#00d4aa", highlightbackground=MUTED,
                                   insertbackground="#00d4aa")
        self.host_entry.insert(0, SERVER_HOST)
        self.host_entry.pack(side=tk.LEFT, ipady=4)

        tk.Label(conn_bar, text="端口:", fg=MUTED,
                 bg=PANEL, font=("Courier New", 10)).pack(side=tk.LEFT, padx=(8, 4))
        self.port_entry = tk.Entry(conn_bar, bg="#252836", fg=TEXT,
                                   font=("Courier New", 10), width=7,
                                   relief=tk.FLAT, highlightthickness=1,
                                   highlightcolor="#00d4aa", highlightbackground=MUTED,
                                   insertbackground="#00d4aa")
        self.port_entry.insert(0, str(SERVER_PORT))
        self.port_entry.pack(side=tk.LEFT, ipady=4)

        self.connect_btn = tk.Button(
            conn_bar, text="连接",
            bg="#2d3748", fg=TEXT,
            font=("Courier New", 10, "bold"),
            relief=tk.FLAT, padx=14, pady=4,
            activebackground="#4a5568",
            cursor="hand2",
            command=self._connect,
        )
        self.connect_btn.pack(side=tk.LEFT, padx=10)

        tk.Label(conn_bar,
                 text="💡 端到端加密 + 防重放 + AEAD 完整性校验，服务器看不到内容",
                 fg=MUTED, bg=PANEL, font=("Courier New", 9)).pack(side=tk.RIGHT, padx=14)

    # ── 连接服务器 ──────────────────────────────

    def _connect(self):
        self._rejecting = False   # 用户重新发起连接 → 复位注册被拒标志
        # 提取前端输入框里填的地址和端口号
        host = self.host_entry.get().strip()
        try:
            port = int(self.port_entry.get().strip())   # 文本字符强转数值
        except ValueError:
            messagebox.showerror("错误", "端口号无效")
            return

        # 弹窗让用户填姓名后返回该 name
        name = simpledialog.askstring("昵称", "请输入你的昵称：", parent=self)  
        if not name or not name.strip():
            return
        self.my_name = name.strip()
        self.sessions = SessionManager(self.my_name, self.private_key, self.public_key)

        # 向服务器的监听地址发起 TCP 连接
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((host, port))
        except Exception as e:
            messagebox.showerror("连接失败", str(e))
            return

        # 发送注册包
        reg = {
            "type": "register",
            "name": self.my_name,
            "pubkey": pubkey_to_pem(self.public_key),   # 把公钥对象转成 PEM 文本格式
        }
        send_msg(self.sock, json.dumps(reg).encode())

        # 更新UI状态
        self.status_lbl.config(text=f"● 已连接 ({self.my_name})", fg="#38a169")
        self.connect_btn.config(state=tk.DISABLED)
        self.input_entry.config(state=tk.NORMAL)
        self.send_btn.config(state=tk.NORMAL)
        self.input_entry.focus()
        self.title(f"🔐 E2E Chat — {self.my_name}")

        self._log_system(f"✅ 已连接到 {host}:{port}，昵称：{self.my_name}")
        self._log_system("🔑 你的公钥已发送给服务器，等待其他用户加入...")

        # 启动接收线程
        # 单开后台接收线程，因为在主程序里调用 recv_msg() 会发生阻塞，导致主界面卡住
        threading.Thread(target=self._recv_loop, daemon=True).start()

    # ── 接收消息循环（后台线程）─────────────────

    def _recv_loop(self):
        """
        后台线程负责'收字节、解析'，真正的解密和更新界面(_handle_message)被丢回主线程执行
        界面只能在主线程里改，后台线程拿到数据后要把改动操作交回主线程去做
        """
        while True:
            try:
                raw = recv_msg(self.sock)
                if raw is None:
                    self.after(0, self._on_disconnected)
                    break
                msg = json.loads(raw.decode())
                # self.after(0, fn, arg) 把 fn(arg) 排进主线程的事件队列, ms 参数填 0 表示"尽快"
                self.after(0, self._handle_message, msg)
            except Exception as e:
                self.after(0, self._on_disconnected)
                break

    def _handle_message(self, msg: dict):
        """
        处理从服务器接收到的所有 JSON 消息（收信中心）。
        
        工作流程（根据消息类型 mtype 分拣）：
        1. "system"（系统消息）: 直接将文本展示在聊天记录区。
        2. "user_list"（名单更新）: 清空并刷新左侧的 UI 在线列表，同时更新本地的
           私人通讯录（peer_keys），将对方的 PEM 公钥文本还原为真实的公钥对象。
        3. "chat"（聊天消息）: 拿出储物柜里的私钥（private_key），将收到的乱码
           payload 解密还原成人类可读的明文，并打上时间戳显示在界面上。
           
        参数:
            msg (dict): 已经经过 json.loads() 解析成字典的原始消息。
        """
        mtype = msg.get("type")

        if mtype == "system":
            self._log_system(msg["text"])

        elif mtype == "register_rejected":
            # 注册被拒（重名）：置幂等抑制标志，关连接、提示改名、复位 UI
            self._rejecting = True
            reason = msg.get("reason", "昵称已被占用")
            self._log_system(f"⚠️ 注册被拒：{reason}。请改用其他昵称后重新连接。")
            try:
                messagebox.showwarning("昵称已被占用", f"{reason}\n请改用其他昵称重新连接。")
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.status_lbl.config(text="● 未连接", fg="#e53e3e")
            self.send_btn.config(state=tk.DISABLED)
            self.input_entry.config(state=tk.DISABLED)
            self.connect_btn.config(state=tk.NORMAL)

        elif mtype == "user_list":
            online = {u["name"] for u in msg["users"] if u["name"] != self.my_name}
            warnings = []
            for user in msg["users"]:
                if user["name"] == self.my_name:
                    continue
                if self.sessions.upsert_peer(user["name"], user["pubkey"]) == KEY_CHANGED:
                    warnings.append(user["name"])
            # 移除已离线的对端（user_list 是全量在线快照）
            for gone in [n for n in list(self.sessions.sessions) if n not in online]:
                del self.sessions.sessions[gone]
            for n in warnings:
                self._log_system(f"⚠️ 警告：{n} 的公钥已变化！请重新核对安全码（可能是中间人攻击）")
            self._redraw_users()
            self._refresh_fp_panel()

        elif mtype in ("handshake", "handshake_ack", "chat"):
            self._render_session_result(self.sessions.handle_message(msg))

    # ── 发送消息 ────────────────────────────────

    def _send_message(self):
        """
        读取用户输入的明文，进行端到端加密并发送给服务器（发信中心）。
        
        加密与发送逻辑：
        1. 点对点私聊：从私人通讯录（peer_keys）中取出目标用户的公钥，
           使用对方的公钥加密明文，打包后发送。
        2. 全员广播（端到端加密的核心特征）：因为服务器无法解密消息，
           所以客户端必须遍历通讯录，使用【每个人的独立公钥】将同一句话
           分别加密 N 次，生成 N 个不同的加密包裹，挨个发给服务器转发。
           
        注意：
        - 只有输入框有文本，且网络已连接（sock 存在）时才会执行。
        - 发送完成后，会自动清空输入框并更新本地聊天记录。
        """
        text = self.input_entry.get().strip()
        if not text or not self.sock or not self.sessions:
            return
        self.input_entry.delete(0, tk.END)
        ts = datetime.now().strftime("%H:%M:%S")
        peer = self.selected_peer_name

        if peer is None:
            # 广播：对每个【已建立安全会话】的对端封装一份
            sent = 0
            for _, packet in self.sessions.broadcast_seal(text):
                try:
                    send_msg(self.sock, json.dumps(packet).encode())
                    sent += 1
                except Exception:
                    pass
            if sent == 0:
                self._log_system("⚠️ 还没有已建立安全会话的用户（先核对安全码并完成握手）")
                return
            self._log_chat(self.my_name, f"[广播] {text}", ts, is_me=True)
        else:
            # 点对点：硬门禁——会话未建立则不发
            sess = self.sessions.get(peer)
            if sess is None or not sess.established:
                self._log_system(f"⚠️ 请先核对 {peer} 的安全码并等待安全会话建立后再发送")
                return
            packet = {
                "type": "chat",
                "from": self.my_name,
                "to":   peer,
                "payload": sess.seal(text),
            }
            send_msg(self.sock, json.dumps(packet).encode())
            self._log_chat(self.my_name, f"→ {peer}: {text}", ts, is_me=True)

    def _on_user_select(self, event):
        # Listbox 鼠标点击监听
        sel = self.user_listbox.curselection()
        if not sel:
            return
        idx = sel[0]
        self.selected_peer_name = self._row_peers[idx] if idx < len(self._row_peers) else None
        self._refresh_fp_panel()

    # ── 用户列表 & 安全码面板 ─────────────────────

    @staticmethod
    def _peer_glyph(sess):
        if sess is None:
            return "❓"
        if sess.established:
            return "🔒"
        if sess.verified:
            return "✅"
        return "❓"

    def _redraw_users(self):
        """按会话状态重绘侧栏：❓未核对 / ✅已核对待握手 / 🔒会话已建立"""
        if not self.sessions:
            return
        self.user_listbox.delete(0, tk.END)
        self.user_listbox.insert(tk.END, "📢 广播给所有人")
        self._row_peers = [None]
        for name in sorted(self.sessions.sessions.keys()):
            sess = self.sessions.get(name)
            self.user_listbox.insert(tk.END, f"{self._peer_glyph(sess)} {name}")
            self._row_peers.append(name)

        # 主界面左侧 Listbox 原来的聊天对象已经离线时，就将聊天对象 selected_peer_name 退回广播模式
        if self.selected_peer_name and self.selected_peer_name not in self._row_peers:
            self.selected_peer_name = None

        # 把高亮补回来，让界面显示和 selected_peer_name 一致
        try:
            idx = self._row_peers.index(self.selected_peer_name)
            self.user_listbox.selection_clear(0, tk.END)
            self.user_listbox.selection_set(idx)
        except (ValueError, tk.TclError):
            # Broadcast (None) or name not found → select row 0 (broadcast)
            self.user_listbox.selection_clear(0, tk.END)
            self.user_listbox.selection_set(0)

    def _refresh_fp_panel(self):
        name = self.selected_peer_name
        if not name or not self.sessions:
            self.fp_label.config(text="（广播 / 选择一个用户查看安全码）")
            self.verify_btn.config(state=tk.DISABLED)
            return
        sess = self.sessions.get(name)
        if sess is None:
            self.fp_label.config(text="（该用户已离线）")
            self.verify_btn.config(state=tk.DISABLED)
            return
        if sess.established:
            status = "🔒 会话已建立"
        elif sess.verified:
            status = "✅ 已验证，等待握手"
        else:
            status = "❓ 未验证（请带外核对）"
        self.fp_label.config(text=f"{sess.fingerprint()}\n{status}")
        self.verify_btn.config(state=tk.DISABLED if sess.verified else tk.NORMAL)

    def _verify_selected(self):
        """用户带外核对通过后点此：标记已验证，并按角色推进握手。"""
        name = self.selected_peer_name
        if not name or not self.sessions:
            return
        sess = self.sessions.get(name)
        if sess is None or sess.verified:
            return
        sess.mark_verified()   # 可能因处理 pending 当场建会话（响应方收到过握手）
        if sess.is_initiator():
            try:
                send_msg(self.sock, json.dumps(sess.start_handshake()).encode())
                self._log_system(f"🔑 已验证 {name}，正在建立安全会话…")
            except Exception as e:
                self._log_system(f"⚠️ 与 {name} 发起握手失败：{e}")
        elif sess.established:
            # 响应方因 pending 握手当场建立了会话 → 回复 ack 给发起方
            ack = {"type": "handshake_ack", "from": self.my_name, "to": name}
            try:
                send_msg(self.sock, json.dumps(ack).encode())
            except Exception:
                pass
            self._log_system(f"🔒 与 {name} 的安全会话已建立")
        else:
            self._log_system(f"✅ 已验证 {name}，等待对方发起安全会话…")
        self._redraw_users()
        self._refresh_fp_panel()

    def _render_session_result(self, result):
        """渲染 SessionManager.handle_message 的结果。"""
        kind = result[0]
        if kind == "handshake":
            _, peer, status = result
            if status == "established":
                # 响应方会话建立成功 → 回复 ack 给发起方
                ack = {"type": "handshake_ack", "from": self.my_name, "to": peer}
                try:
                    send_msg(self.sock, json.dumps(ack).encode())
                except Exception:
                    pass
                self._log_system(f"🔒 与 {peer} 的安全会话已建立")
                self._redraw_users()
                self._refresh_fp_panel()
            elif status == "need_verify":
                self._log_system(f"🔔 {peer} 想建立安全会话，请先核对其安全码再点「标记已验证」")
                self._redraw_users()
            elif status == "unknown_peer":
                self._log_system(f"⚠️ 收到未知用户 {peer} 的握手，已忽略")
        elif kind == "handshake_ack":
            _, peer, status = result
            if status == "established":
                self._log_system(f"🔒 与 {peer} 的安全会话已建立")
                self._redraw_users()
                self._refresh_fp_panel()
        elif kind == "chat":
            _, peer, ok, payload = result
            if ok:
                ts = datetime.now().strftime("%H:%M:%S")
                self._log_chat(peer, payload, ts, is_me=False)
            else:
                self._log_system(f"⚠️ 已拒绝来自 {peer} 的消息：{payload}")

    # ── 日志输出工具 ────────────────────────────

    def _append(self, text, tag=None):
        # 把字写到聊天区
        self.chat_box.config(state=tk.NORMAL)
        if tag:
            self.chat_box.insert(tk.END, text, tag)
        else:
            self.chat_box.insert(tk.END, text)
        self.chat_box.config(state=tk.DISABLED)
        self.chat_box.see(tk.END)

    def _log_system(self, text: str):
        # 打印系统通知
        self._append(f"\n  {text}\n", "system")

    def _log_chat(self, sender: str, text: str, ts: str, is_me: bool):
        # 打印聊天对话
        tag = "me" if is_me else "other"
        self._append(f"\n[{ts}] {sender}\n", tag)
        self._append(f"  {text}\n", "body")

    def _log_debug(self, text: str):
        # 打印橙色调试信息
        self._append(f"{text}\n", "debug")

    def _on_disconnected(self):
        # 注册被拒导致的关 socket 会触发本回调（可能多次）；只判断、不复位，
        # 与断线回调的次数/顺序彻底解耦（复位放在 _connect 开头）。
        if self._rejecting:
            return
        self._log_system("⚠️ 与服务器的连接已断开")
        self.status_lbl.config(text="● 已断开", fg="#e53e3e")
        self.send_btn.config(state=tk.DISABLED)
        self.input_entry.config(state=tk.DISABLED)
        self.connect_btn.config(state=tk.NORMAL)


if __name__ == '__main__':
    app = ChatApp()
    app.mainloop()
