from __future__ import annotations

import json
import pathlib
from datetime import date, timedelta

MAX_RECORDS = 180
MAX_NODE_RECORDS = 20000


def load_history(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    records: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records[-MAX_RECORDS:]


def append_history(path: pathlib.Path, record: dict) -> list[dict]:
    records = load_history(path)
    records.append(record)
    records = records[-MAX_RECORDS:]
    path.write_text(
        "\n".join(json.dumps(item, ensure_ascii=False) for item in records) + "\n",
        encoding="utf-8",
    )
    return records


def update_node_history(path: pathlib.Path, nodes, run_date: str) -> dict:
    """Track publication continuity for each node without storing credentials."""
    try:
        current_date = date.fromisoformat(run_date)
    except ValueError as exc:
        raise ValueError(f"invalid run_date: {run_date}") from exc

    records: dict[str, dict] = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                records = loaded
        except (json.JSONDecodeError, OSError):
            records = {}

    seen = set()
    for node in nodes:
        fingerprint = node.fingerprint
        seen.add(fingerprint)
        previous = records.get(fingerprint, {})
        first_seen = previous.get("first_seen") or run_date
        last_seen = previous.get("last_seen") or run_date
        total_runs = int(previous.get("total_runs", 0))
        streak = int(previous.get("consecutive_days", 0))
        if last_seen != run_date:
            total_runs += 1
            try:
                gap = (current_date - date.fromisoformat(last_seen)).days
            except ValueError:
                gap = 0
            streak = streak + 1 if gap == 1 else 1
        elif total_runs == 0:
            total_runs = 1
            streak = 1

        latency = node.params.get("latency_ms")
        samples = int(previous.get("latency_samples", 0))
        latency_sum = float(previous.get("latency_sum_ms", 0.0))
        if isinstance(latency, (int, float)) and latency >= 0:
            if last_seen != run_date or samples == 0:
                samples += 1
                latency_sum += float(latency)
        records[fingerprint] = {
            "first_seen": first_seen,
            "last_seen": run_date,
            "total_runs": total_runs,
            "consecutive_days": streak,
            "last_latency_ms": latency,
            "best_latency_ms": min(
                [value for value in (previous.get("best_latency_ms"), latency)
                 if isinstance(value, (int, float))],
                default=None,
            ),
            "latency_samples": samples,
            "latency_sum_ms": round(latency_sum, 2),
            "avg_latency_ms": round(latency_sum / samples, 1) if samples else None,
        }

    # Keep the most recently observed records when the file grows beyond the cap.
    if len(records) > MAX_NODE_RECORDS:
        records = dict(sorted(
            records.items(),
            key=lambda item: item[1].get("last_seen", ""),
            reverse=True,
        )[:MAX_NODE_RECORDS])

    path.write_text(
        json.dumps(records, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "tracked_nodes": len(records),
        "seen_today": len(seen),
        "returning_nodes": sum(1 for fp in seen if records[fp]["total_runs"] > 1),
        "stable_7d": sum(1 for fp in seen if records[fp]["consecutive_days"] >= 7),
    }


def render_markdown(records: list[dict], days: int = 14) -> str:
    recent = [item for item in records if item.get("date")][-days:]
    lines = [
        "# 节点质量趋势",
        "",
        f"最近 {len(recent)} 次运行。由流水线自动生成，勿手工编辑。",
        "",
        "| 日期 | 抓取 | 静态通过 | 基础探测失败 | 真实可用 | 最终 | 耗时 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in recent:
        lines.append(
            "| {date} | {fetched} | {precheck} | {ws_dead} | {alive} | {final} | {seconds}s |".format(
                date=item.get("date", "-"),
                fetched=item.get("fetched", 0),
                precheck=item.get("precheck", 0),
                ws_dead=item.get("probe_failed", item.get("ws_dead", 0)),
                alive=item.get("alive_reliable", 0),
                final=item.get("final", 0),
                seconds=item.get("total_seconds", "-"),
            )
        )

    last = recent[-1] if recent else None
    if last and last.get("sources"):
        lines += [
            "",
            "## 最近一次各源贡献",
            "",
            "| 源 | 抓取 | 最终 | 存活率 |",
            "| --- | --- | --- | --- |",
        ]
        for name, stats in sorted(last["sources"].items(),
                                  key=lambda pair: -pair[1].get("final", 0)):
            fetched = stats.get("fetched", 0)
            final = stats.get("final", 0)
            rate = f"{final / fetched * 100:.0f}%" if fetched else "-"
            lines.append(f"| {name} | {fetched} | {final} | {rate} |")
    return "\n".join(lines) + "\n"
