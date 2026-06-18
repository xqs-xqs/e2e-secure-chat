"""
test_server.py — 服务器重名检查助手测试（改进 B）
==================================================
覆盖注册时原子 check-and-insert 所依赖的 name_taken 逻辑。
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from server import name_taken


def test_name_taken_empty():
    assert name_taken({}, "alice") is False


def test_name_taken_present():
    clients = {object(): {"name": "alice", "pubkey": "PEM"}}
    assert name_taken(clients, "alice") is True


def test_name_taken_other_name():
    clients = {object(): {"name": "alice", "pubkey": "PEM"}}
    assert name_taken(clients, "bob") is False


if __name__ == '__main__':
    import pytest
    pytest.main([__file__, '-v'])
