"""
net_utils.py — 共享网络收发工具模块
====================================
把 server.py 和 client.py 都用到的「带长度前缀」消息收发函数集中在这里，
避免两个文件各写一遍（保持与 crypto_utils 同样的「单一来源」思路）。

注意分层：本模块只管网络字节收发，不涉及任何加密逻辑。
加密相关请用 crypto_utils.py，两者互不依赖。

协议：每条消息 = 4 字节大端长度前缀 + 对应字节数的数据本体（防粘包）。
"""
# 实现 Python 数组与字节相互转换的标准库
import struct
from typing import Optional


def send_msg(sock, data: bytes):
    """先发 4 字节长度，再发数据本体"""
    length = struct.pack('>I', len(data))
    sock.sendall(length + data)


def recv_msg(sock) -> Optional[bytes]:
    """
    先读 4 字节长度，再读对应字节数的数据。
    连接关闭或数据不完整时返回 None。
    """
    raw_len = _recv_exact(sock, 4)
    if raw_len is None:
        return None
    length = struct.unpack('>I', raw_len)[0]
    return _recv_exact(sock, length)


def _recv_exact(sock, n: int) -> Optional[bytes]:
    """精确读取 n 字节；连接中途关闭则返回 None"""
    buf = b''
    # TCP 面向流的特性，sock.recv(k) 一次最多拿 k 字节
    # 通过 while 强制确保最终能收集够 k 个字节
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf
