from __future__ import annotations

import asyncio
import base64
import os
import re
import logging
import ssl
import time
from dataclasses import dataclass

from vpnnode.models import Node

log = logging.getLogger(__name__)


@dataclass
class ProbeResult:
    ok: bool
    attempts: int = 1
    failures: int = 0
    handshake_ms: int | None = None
    tls_ok: bool | None = None
    ws_ok: bool | None = None
    error: str = ""

    def merge(self, other: "ProbeResult") -> "ProbeResult":
        """同一节点多次探测的合并：任一成功即整体成功。"""
        if other.ok:
            return other
        return self


def _needs_tls(node: Node) -> bool:
    return bool(node.params.get("tls")) or node.protocol == "trojan"


def _is_reality(node: Node) -> bool:
    return node.params.get("security") == "reality" or bool(node.params.get("reality_pbk"))


def _is_udp(node: Node) -> bool:
    return node.protocol == "hysteria2"


async def _close(writer) -> None:
    try:
        writer.close()
    except Exception:
        pass
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=1)
    except Exception:
        pass


async def _tcp_connect(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        await _close(writer)
        return True, ""
    except asyncio.TimeoutError:
        return False, "timeout"
    except Exception as exc:
        return False, type(exc).__name__


async def _tls_connect(host: str, port: int, sni: str, timeout: float) -> tuple[bool, str]:
    """校验证书链；返回 (证书是否合法, 错误信息)。"""
    ctx = ssl.create_default_context()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni or host),
            timeout=timeout,
        )
        await _close(writer)
        return True, ""
    except ssl.SSLCertVerificationError as exc:
        return False, f"cert:{str(exc)[:120]}"
    except asyncio.TimeoutError:
        return False, "tls_timeout"
    except Exception as exc:
        return False, f"tls:{type(exc).__name__}"


STATUS_RE = re.compile(rb"HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})")


def build_ws_request(path: str, host: str, key: str | None = None) -> str:
    """Compatibility helper; the live probe pipeline delegates WS validation to Mihomo."""
    key = key or base64.b64encode(os.urandom(16)).decode()
    return (
        f"GET {path or '/'} HTTP/1.1\\r\\n"
        f"Host: {host}\\r\\n"
        "Upgrade: websocket\\r\\n"
        "Connection: Upgrade\\r\\n"
        f"Sec-WebSocket-Key: {key}\\r\\n"
        "Sec-WebSocket-Version: 13\\r\\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\\r\\n"
        "\\r\\n"
    )


def parse_http_status(line: bytes) -> int | None:
    match = STATUS_RE.match(line)
    return int(match.group(1)) if match else None


async def _probe_once(node: Node, timeout: float) -> ProbeResult:
    """只做一次基础端点检查；WS/协议级可用性由后续 Mihomo 真实请求验证。"""
    start = time.monotonic()
    if _is_udp(node):
        # UDP 不能用 TCP 探测替代；最终可用性必须由 Mihomo 端到端验证。
        return ProbeResult(ok=True, attempts=1, failures=0, handshake_ms=None,
                           tls_ok=None, error="udp_unverified")

    if _needs_tls(node) and not _is_reality(node):
        # TLS 握手本身已包含 TCP 建连，不再先 TCP connect 再重复 TLS connect。
        cert_ok, tls_error = await _tls_connect(
            node.server, node.port, node.params.get("sni", ""), timeout
        )
        elapsed = int((time.monotonic() - start) * 1000)
        if not cert_ok and not tls_error.startswith("cert:"):
            return ProbeResult(ok=False, attempts=1, failures=1,
                               handshake_ms=None, tls_ok=None, error=tls_error)
        return ProbeResult(ok=True, attempts=1, failures=0, handshake_ms=elapsed,
                           tls_ok=cert_ok, error="" if cert_ok else tls_error)

    tcp_ok, tcp_error = await _tcp_connect(node.server, node.port, timeout)
    elapsed = int((time.monotonic() - start) * 1000)
    if not tcp_ok:
        return ProbeResult(ok=False, attempts=1, failures=1, handshake_ms=None,
                           tls_ok=None, error=tcp_error)
    return ProbeResult(ok=True, attempts=1, failures=0,
                       handshake_ms=elapsed, tls_ok=None)


async def probe_nodes(nodes: list[Node], cfg: dict | None = None) -> dict[str, ProbeResult]:
    cfg = cfg or {}
    timeout = float(cfg.get("probe_timeout_s", 5))
    attempts = int(cfg.get("tcp_fail_threshold", 2))
    concurrency = int(cfg.get("probe_concurrency", 30))
    semaphore = asyncio.Semaphore(concurrency)

    async def run(node: Node) -> tuple[str, ProbeResult]:
        async with semaphore:
            result = await _probe_once(node, timeout)
            for _ in range(attempts - 1):
                if result.ok:
                    break
                result.failures += 1
                result = result.merge(await _probe_once(node, timeout))
            return node.fingerprint, result

    pairs = await asyncio.gather(*(run(n) for n in nodes))
    return dict(pairs)
