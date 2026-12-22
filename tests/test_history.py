from vpnnode.history import (
    append_history, load_history, render_markdown, update_node_history,
)
from vpnnode.models import Node


def test_append_and_render(tmp_path):
    path = tmp_path / "history.jsonl"
    record = {
        "date": "2026-11-19",
        "fetched": 100,
        "precheck": 50,
        "ws_dead": 5,
        "alive_reliable": 20,
        "final": 18,
        "total_seconds": 120,
        "sources": {"src-a": {"fetched": 100, "final": 18}},
    }
    records = append_history(path, record)
    assert len(records) == 1
    assert load_history(path)[0]["fetched"] == 100

    markdown = render_markdown(load_history(path))
    assert "节点质量趋势" in markdown
    assert "| 2026-11-19 | 100 | 50 | 5 | 20 | 18 | 120s |" in markdown
    assert "| src-a | 100 | 18 | 18% |" in markdown


def test_load_skips_bad_lines(tmp_path):
    path = tmp_path / "history.jsonl"
    path.write_text('{"date": "2026-11-19", "final": 10}\nnot json\n', encoding="utf-8")
    records = load_history(path)
    assert len(records) == 1
    assert records[0]["final"] == 10


def test_render_handles_empty():
    markdown = render_markdown([])
    assert "节点质量趋势" in markdown
    assert "| 日期 |" in markdown


def test_node_history_tracks_consecutive_days_and_latency(tmp_path):
    path = tmp_path / "node_history.json"
    node = Node("ss", "node", "1.1.1.1", 8388, {"latency_ms": 120})
    first = update_node_history(path, [node], "2026-12-19")
    assert first["seen_today"] == 1
    assert first["returning_nodes"] == 0

    node.params["latency_ms"] = 100
    second = update_node_history(path, [node], "2026-12-20")
    assert second["returning_nodes"] == 1
    assert second["stable_7d"] == 0

    import json
    record = json.loads(path.read_text(encoding="utf-8"))[node.fingerprint]
    assert record["first_seen"] == "2026-12-19"
    assert record["last_seen"] == "2026-12-20"
    assert record["total_runs"] == 2
    assert record["consecutive_days"] == 2
    assert record["best_latency_ms"] == 100
    assert record["avg_latency_ms"] == 110.0


def test_node_history_resets_streak_after_gap(tmp_path):
    path = tmp_path / "node_history.json"
    node = Node("ss", "node", "1.1.1.1", 8388, {})
    update_node_history(path, [node], "2026-12-18")
    update_node_history(path, [node], "2026-12-20")
    import json
    record = json.loads(path.read_text(encoding="utf-8"))[node.fingerprint]
    assert record["total_runs"] == 2
    assert record["consecutive_days"] == 1
