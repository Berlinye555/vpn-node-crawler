import asyncio

from vpnnode.models import Node
from vpnnode.pipeline import export_candidates, fetch_all


def test_fetch_all_requires_explicit_active_probe_opt_in(monkeypatch):
    async def fake_fetch(spec):
        return [Node("ss", "n", "example.com", 8388, {"password": "secret"})]

    monkeypatch.setitem(__import__("vpnnode.pipeline", fromlist=["FETCHERS"]).FETCHERS,
                        "fake", fake_fetch)
    nodes, failed = asyncio.run(fetch_all([
        {"type": "fake"},
        {"type": "fake", "active_probe_authorized": True},
    ]))

    assert not failed
    assert nodes[0].params.get("active_probe_authorized") is not True
    assert nodes[1].params["active_probe_authorized"] is True


def test_static_candidates_never_export_credentials():
    node = Node("ss", "n", "example.com", 8388,
                {"password": "must-not-leak", "uuid": "also-secret"})
    rows = export_candidates([node])
    assert len(rows) == 1
    assert rows[0]["active_probe"] == "not_authorized"
    assert "password" not in rows[0]
    assert "uuid" not in rows[0]


def test_aggregate_preserves_authorization_for_duplicate_fingerprint():
    from vpnnode.aggregator import aggregate

    public = Node("ss", "public", "example.com", 8388, {"password": "secret"})
    authorized = Node("ss", "authorized", "example.com", 8388,
                      {"password": "secret", "active_probe_authorized": True})
    kept, stats = aggregate([public, authorized])

    assert stats["duplicates"] == 1
    assert len(kept) == 1
    assert kept[0].params["active_probe_authorized"] is True
    assert kept[0].params["active_probe_authorized_by"] == authorized.source



def test_audit_only_when_reputation_removes_all_authorized_nodes():
    from vpnnode.pipeline import _has_no_authorized_nodes_after_reputation

    report = {"stats": {"authorization": {
        "authorized_before_reputation": 3,
        "authorized_for_active_probe": 0,
        "static_only": 12,
    }}}
    assert _has_no_authorized_nodes_after_reputation(report) is True


def test_not_audit_only_when_authorized_nodes_remain():
    from vpnnode.pipeline import _has_no_authorized_nodes_after_reputation

    report = {"stats": {"authorization": {
        "authorized_before_reputation": 3,
        "authorized_for_active_probe": 1,
        "static_only": 12,
    }}}
    assert _has_no_authorized_nodes_after_reputation(report) is False



def test_empty_online_result_blocks_subscription_write():
    from vpnnode.pipeline import _is_empty_online_result

    assert _is_empty_online_result(offline=False, final_count=0) is True
    assert _is_empty_online_result(offline=False, final_count=1) is False
    assert _is_empty_online_result(offline=True, final_count=0) is False
