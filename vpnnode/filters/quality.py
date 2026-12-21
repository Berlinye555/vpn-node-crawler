from __future__ import annotations

from vpnnode.filters.probe import ProbeResult
from vpnnode.models import Node
from vpnnode.renderers.clash import is_resistant

SORT_UNKNOWN = 10**6


def _sort_value(node: Node, result: ProbeResult) -> float:
    """优先用 alive 阶段实测的真实请求延迟；没有时退回握手耗时。

    hysteria2 走 UDP，没有 TCP 握手，handshake_ms 为 None；若只按握手排序
    会被固定排到最后，在总量截断时永远选不上。
    """
    latency = node.params.get("latency_ms")
    if isinstance(latency, (int, float)):
        return float(latency)
    if result.handshake_ms is not None:
        return result.handshake_ms
    return SORT_UNKNOWN


def apply_quality(
    nodes: list[Node],
    results: dict[str, ProbeResult],
    cfg: dict | None = None,
) -> tuple[list[Node], list[tuple[Node, str]]]:
    cfg = cfg or {}
    max_ms = int(cfg.get("max_handshake_ms", 3000))
    fail_threshold = int(cfg.get("tcp_fail_threshold", 2))
    tls_policy = cfg.get("tls_policy", "strict")
    per_group = int(cfg.get("max_nodes_per_group", 30))
    total_limit = int(cfg.get("max_nodes_total", 300))
    resistant_quota = max(0, int(cfg.get("resistant_quota", 0)))

    kept: list[Node] = []
    rejected: list[tuple[Node, str]] = []
    passed: list[tuple[Node, ProbeResult]] = []

    for node in nodes:
        result = results.get(node.fingerprint)
        if result is None:
            rejected.append((node, "not_probed"))
            continue
        if not result.ok or result.failures >= fail_threshold:
            rejected.append((node, "connect_failed"))
            continue
        if result.tls_ok is False and tls_policy == "strict":
            rejected.append((node, "bad_certificate"))
            continue
        if result.ws_ok is False:
            rejected.append((node, "ws_dead"))
            continue
        if result.handshake_ms is not None and result.handshake_ms > max_ms:
            rejected.append((node, "slow_handshake"))
            continue
        if result.tls_ok is False:
            node.params["self_signed"] = True
        passed.append((node, result))

    passed.sort(key=lambda pair: _sort_value(pair[0], pair[1]))

    group_count: dict[str, int] = {}
    kept_pairs: list[tuple[Node, ProbeResult]] = []

    def try_keep(pair: tuple[Node, ProbeResult], force: bool = False) -> str | None:
        node = pair[0]
        if not force and len(kept_pairs) >= total_limit:
            return "over_total_limit"
        # reputation 的 ip-api 可能查不到国家；用 exit_probe 的出口国家兜底
        country = str(node.params.get("country") or node.params.get("exit_loc") or "").upper()
        if country and not force and group_count.get(country, 0) >= per_group:
            return "over_group_limit"
        if country:
            group_count[country] = group_count.get(country, 0) + 1
        # 无国家信息（信誉查询失败/关闭）时不套用单组上限，只受总量约束
        kept_pairs.append(pair)
        return None

    # 钉住节点优先保留，不占总量与单国名额
    unpinned: list[tuple[Node, ProbeResult]] = []
    for pair in passed:
        if pair[0].params.get("pinned"):
            try_keep(pair, force=True)
        else:
            unpinned.append(pair)

    if resistant_quota:
        reserved = 0
        remaining: list[tuple[Node, ProbeResult]] = []
        for pair in unpinned:
            if reserved < resistant_quota and is_resistant(pair[0]):
                if try_keep(pair) is None:
                    reserved += 1
                    continue
            remaining.append(pair)
    else:
        remaining = unpinned

    for pair in remaining:
        reason = try_keep(pair)
        if reason:
            rejected.append((pair[0], reason))

    kept_pairs.sort(key=lambda pair: _sort_value(pair[0], pair[1]))
    kept = [node for node, _ in kept_pairs]
    return kept, rejected
