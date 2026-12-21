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


def test_remote_clash_field_cannot_self_authorize_active_probe():
    from vpnnode.parsers.clash import parse_clash_yaml

    nodes = parse_clash_yaml("""
proxies:
  - name: untrusted
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: secret
    active_probe_authorized: true
""")

    assert len(nodes) == 1
    assert nodes[0].params.get("active_probe_authorized") is not True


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



def _pipeline_args(tmp_path, *, offline=""):
    import argparse

    config = tmp_path / "config"
    config.mkdir()
    (config / "sources.yaml").write_text("sources: []\n", encoding="utf-8")
    (config / "filters.yaml").write_text("intel_enabled: false\n", encoding="utf-8")
    output = tmp_path / "output"
    output.mkdir()
    (output / "clash.yaml").write_text("previous-clash", encoding="utf-8")
    (output / "sub.base64").write_text("previous-subscription", encoding="utf-8")
    return argparse.Namespace(
        config=str(config),
        out=str(output),
        offline=offline,
        mihomo="",
        allow_unverified=True,
        no_probe=True,
        no_reputation=True,
        no_upload=True,
        min_nodes=0,
        verbose=False,
    )


def test_online_unauthorized_nodes_are_audit_only_and_preserve_subscriptions(
    tmp_path, monkeypatch
):
    import json
    from vpnnode import pipeline

    node = Node("ss", "public-node", "example.com", 8388, {"password": "secret"})
    node.source = "public:test"
    args = _pipeline_args(tmp_path)
    args.no_probe = False
    output = tmp_path / "output"
    probed = []

    async def fake_fetch_all(_specs):
        return [node], []

    async def fake_probe(nodes, _filters):
        probed.extend(nodes)
        return {}

    monkeypatch.setattr(pipeline, "fetch_all", fake_fetch_all)
    monkeypatch.setattr(pipeline, "precheck", lambda nodes, _filters: (nodes, []))
    monkeypatch.setattr(pipeline, "probe_nodes", fake_probe)

    report = asyncio.run(pipeline.run_pipeline(args))

    assert report["status"] == "audit_only_no_authorized_nodes"
    assert report["stats"]["subscription_updated"] is False
    assert probed == []
    assert (output / "clash.yaml").read_text(encoding="utf-8") == "previous-clash"
    assert (output / "sub.base64").read_text(encoding="utf-8") == "previous-subscription"
    candidates = json.loads((output / "candidates.json").read_text(encoding="utf-8"))
    assert len(candidates) == 1
    assert candidates[0]["server"] == "example.com"
    assert "password" not in candidates[0]


def test_online_authorized_nodes_filtered_to_zero_preserve_subscriptions(
    tmp_path, monkeypatch
):
    import pytest
    from vpnnode import pipeline

    node = Node(
        "ss", "authorized-node", "example.com", 8388,
        {"password": "secret", "active_probe_authorized": True},
    )
    node.source = "authorized:test"
    args = _pipeline_args(tmp_path)
    output = tmp_path / "output"

    async def fake_fetch_all(_specs):
        return [node], []

    monkeypatch.setattr(pipeline, "fetch_all", fake_fetch_all)
    monkeypatch.setattr(pipeline, "precheck", lambda nodes, _filters: (nodes, []))
    monkeypatch.setattr(
        pipeline, "apply_quality",
        lambda _nodes, _results, _filters: ([], [(node, "forced_quality_rejection")]),
    )

    with pytest.raises(pipeline.InsufficientNodes):
        asyncio.run(pipeline.run_pipeline(args))

    assert (output / "clash.yaml").read_text(encoding="utf-8") == "previous-clash"
    assert (output / "sub.base64").read_text(encoding="utf-8") == "previous-subscription"


def test_offline_empty_result_is_not_blocked_by_online_fail_closed_guard(
    tmp_path, monkeypatch
):
    from vpnnode import pipeline

    args = _pipeline_args(tmp_path, offline="offline-fixtures")
    output = tmp_path / "output"
    monkeypatch.setattr(pipeline, "offline_load", lambda _directory: [])
    monkeypatch.setattr(pipeline, "precheck", lambda nodes, _filters: (nodes, []))
    monkeypatch.setattr(pipeline, "apply_quality", lambda _nodes, _results, _filters: ([], []))

    report = asyncio.run(pipeline.run_pipeline(args))

    assert report["mode"] == "offline"
    assert report["stats"]["final"] == 0
    assert (output / "clash.yaml").exists()
    assert (output / "sub.base64").read_text(encoding="utf-8") == ""



def test_public_source_metadata_redacts_credentials_and_tokens():
    from vpnnode.pipeline import _safe_source_spec, _short_source

    spec = {
        "type": "subscription",
        "url": "https://user:password@example.com/private/path?token=secret#fragment",
        "headers": {"Authorization": "Bearer header-secret"},
        "active_probe_authorized": True,
    }

    safe = _safe_source_spec(spec)
    assert safe == {
        "type": "subscription",
        "url": "https://example.com",
        "active_probe_authorized": True,
    }
    assert _short_source(
        "subscription:https://user:password@example.com/private/path?token=secret"
    ) == "subscription:https://example.com"
