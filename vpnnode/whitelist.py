"""本地实测后生成「白名单订阅」：只保留在本机真能用的节点。

CI 在境外跑，测不出「境外能连、国内被墙」；本模块配合 tools/local_check.py
在境内逐节点实测后调用，把可用节点名以外的配置从 Clash 文件里裁掉，
并同步清理分组与规则，避免订阅里残留不可用节点或悬空引用。
"""

from __future__ import annotations

import yaml

# Clash 内建目标，裁剪分组成员时必须保留
BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL"}


def filter_clash(text: str, keep: set[str]) -> str:
    """只保留 keep 中的节点，同步裁剪分组与规则。

    - proxies 仅保留 name 落在 keep 里的条目（原样保留协议字段）；
    - 每组 members 只保留 keep 中的节点或内建目标；
    - 过滤后为空的组会被删除，引用它的组随之收缩（迭代到不动点）；
    - rules 中指向被删组的 token 改指第一个仍非空的 url-test 组，否则 DIRECT。

    keep 与配置无交集时抛 ValueError，由调用方决定不落盘。
    """
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError("不是合法的 Clash 配置")

    proxies = [p for p in (doc.get("proxies") or [])
               if isinstance(p, dict) and p.get("name") in keep]
    if not proxies:
        raise ValueError("keep 与配置中的节点无交集")

    groups = [g for g in (doc.get("proxy-groups") or []) if isinstance(g, dict)]
    surviving = {g.get("name") for g in groups}
    members_by_group: dict[str, list[str]] = {}

    # 组可以引用其它组：删掉空组可能连带清空引用它的组，迭代到稳定
    changed = True
    while changed:
        changed = False
        for group in groups:
            name = group.get("name")
            raw = group.get("proxies") or []
            kept = [m for m in raw
                    if m in keep or m in BUILTIN_TARGETS or m in surviving]
            kept = [m for m in kept if m != name]
            members_by_group[name] = kept
            if not kept and name in surviving:
                surviving.discard(name)
                changed = True

    kept_groups = [g for g in groups if g.get("name") in surviving]
    for group in kept_groups:
        group["proxies"] = members_by_group[group["name"]]

    removed = {g.get("name") for g in groups} - surviving
    fallback = next(
        (g["name"] for g in kept_groups
         if g.get("type") == "url-test" and members_by_group[g["name"]]),
        "DIRECT",
    )
    rules = []
    for rule in (doc.get("rules") or []):
        parts = [part.strip() for part in str(rule).split(",")]
        parts = [fallback if part in removed else part for part in parts]
        rules.append(",".join(parts))

    doc["proxies"] = proxies
    doc["proxy-groups"] = kept_groups
    doc["rules"] = rules
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
