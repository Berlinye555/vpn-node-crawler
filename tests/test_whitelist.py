import pytest
import yaml

from vpnnode.whitelist import filter_clash


BASE = """
proxies:
- {name: A, type: ss, server: a.com, port: 8388, cipher: aes-256-gcm, password: p}
- {name: B, type: vless, server: b.com, port: 443, uuid: u, tls: true}
- {name: C, type: trojan, server: c.com, port: 443, password: p}
proxy-groups:
- {name: 自动, type: url-test, url: 'https://www.gstatic.com/generate_204', proxies: [A, B, C]}
- {name: 美国, type: url-test, url: 'https://www.gstatic.com/generate_204', proxies: [A]}
- {name: 手动, type: select, proxies: [A, B, C, DIRECT]}
rules:
- MATCH,自动
"""


def test_keeps_only_available_proxies_and_prunes_groups():
    doc = yaml.safe_load(filter_clash(BASE, {"B"}))
    assert [p["name"] for p in doc["proxies"]] == ["B"]
    groups = {g["name"]: g for g in doc["proxy-groups"]}
    assert groups["自动"]["proxies"] == ["B"]
    # 内建目标 DIRECT 不能被当节点过滤掉
    assert groups["手动"]["proxies"] == ["B", "DIRECT"]
    # 美国组只剩 A，A 不可用 → 空组删除
    assert "美国" not in groups


def test_rules_repoint_when_default_group_is_emptied():
    text = """
proxies:
- {name: A, type: ss, server: a.com, port: 8388, cipher: aes-256-gcm, password: p}
- {name: B, type: vless, server: b.com, port: 443, uuid: u, tls: true}
proxy-groups:
- {name: 自动, type: url-test, url: 'https://x/204', proxies: [A]}
- {name: 备用, type: url-test, url: 'https://x/204', proxies: [A, B]}
rules:
- MATCH,自动
"""
    doc = yaml.safe_load(filter_clash(text, {"B"}))
    # 自动组只剩不可用的 A → 被删；MATCH 指到仍非空的「备用」组，避免指向悬空组
    assert [g["name"] for g in doc["proxy-groups"]] == ["备用"]
    assert doc["rules"][-1] == "MATCH,备用"


def test_empty_intersection_raises():
    with pytest.raises(ValueError):
        filter_clash(BASE, {"Z"})


def test_non_clash_document_raises():
    with pytest.raises(ValueError):
        filter_clash("just a string", {"B"})


def test_preserves_protocol_fields_of_kept_nodes():
    text = """
proxies:
- {name: R, type: vless, server: r.com, port: 443, uuid: u, tls: true,
   servername: r.com, reality-opts: {public-key: pbk, short-id: ab}, network: tcp}
proxy-groups:
- {name: 自动, type: url-test, url: 'https://x/204', proxies: [R]}
rules:
- MATCH,自动
"""
    doc = yaml.safe_load(filter_clash(text, {"R"}))
    proxy = doc["proxies"][0]
    assert proxy["reality-opts"]["public-key"] == "pbk"
    assert proxy["servername"] == "r.com"
