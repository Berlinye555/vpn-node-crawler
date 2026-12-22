import asyncio

from vpnnode.filters import probe as probe_mod
from vpnnode.models import Node


def test_tls_probe_does_not_open_tcp_twice(monkeypatch):
    calls = []

    async def fake_tls(host, port, sni, timeout):
        calls.append(("tls", host, port, sni))
        return True, ""

    async def fake_tcp(host, port, timeout):
        calls.append(("tcp", host, port))
        return True, ""

    monkeypatch.setattr(probe_mod, "_tls_connect", fake_tls)
    monkeypatch.setattr(probe_mod, "_tcp_connect", fake_tcp)
    node = Node("vless", "tls", "example.com", 443, {"tls": True, "sni": "example.com"})

    result = asyncio.run(probe_mod._probe_once(node, 2))

    assert result.ok is True
    assert result.tls_ok is True
    assert [call[0] for call in calls] == ["tls"]


def test_ws_uses_basic_tls_check_and_leaves_protocol_validation_to_mihomo(monkeypatch):
    calls = []

    async def fake_tls(host, port, sni, timeout):
        calls.append("tls")
        return True, ""

    async def fake_tcp(host, port, timeout):
        calls.append("tcp")
        return True, ""

    monkeypatch.setattr(probe_mod, "_tls_connect", fake_tls)
    monkeypatch.setattr(probe_mod, "_tcp_connect", fake_tcp)
    node = Node("vless", "ws", "example.com", 443,
                {"tls": True, "network": "ws", "sni": "example.com"})

    result = asyncio.run(probe_mod._probe_once(node, 2))

    assert result.ok is True
    assert result.ws_ok is None
    assert calls == ["tls"]


def test_plain_tcp_probe_uses_one_connection(monkeypatch):
    calls = []

    async def fake_tcp(host, port, timeout):
        calls.append("tcp")
        return True, ""

    monkeypatch.setattr(probe_mod, "_tcp_connect", fake_tcp)
    node = Node("ss", "plain", "example.com", 8388, {})

    result = asyncio.run(probe_mod._probe_once(node, 2))

    assert result.ok is True
    assert calls == ["tcp"]
