"""
app.core.infra_status Docstring
"""
import asyncio
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import aiohttp
import dns.resolver


@dataclass
class _Cache:
    ts: float = 0.0
    ttl: int = 0
    value: Optional[Dict[str, Any]] = None


_cache = _Cache()


def _parse_targets(raw: str) -> List[Tuple[str, str]]:
    items: List[Tuple[str, str]] = []
    for part in (raw or "").split(";"):
        s = part.strip()
        if not s:
            continue
        if "," in s:
            name, val = s.split(",", 1)
            items.append((name.strip(), val.strip()))
        else:
            items.append(("", s))
    return items


async def _check_http(session: aiohttp.ClientSession, name: str, url: str, timeout_sec: int) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout_sec), allow_redirects=True) as resp:
            await resp.read()
            ms = int((time.perf_counter() - t0) * 1000)
            ok = 200 <= resp.status < 400
            return {"name": name or url, "ok": ok, "status": resp.status, "ms": ms, "url": url}
    except Exception as e:
        ms = int((time.perf_counter() - t0) * 1000)
        return {"name": name or url, "ok": False, "status": None, "ms": ms, "url": url, "error": str(e)}


def _tls_expiry_days(host: str, port: int, timeout_sec: int) -> Tuple[bool, Optional[int], Optional[str]]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout_sec) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            if not isinstance(cert, dict) or not cert:
                return False, None, "no_certificate"
            not_after = cert.get("notAfter")
            if not isinstance(not_after, str) or not not_after:
                return False, None, "invalid_notAfter"
            t = ssl.cert_time_to_seconds(not_after)
            days = int((t - time.time()) // 86400)
            return True, days, None


async def _check_tls(name: str, hostport: str, timeout_sec: int) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        host, port_s = hostport.rsplit(":", 1)
        port = int(port_s)
        ok, days, err = await asyncio.to_thread(_tls_expiry_days, host, port, timeout_sec)
        ms = int((time.perf_counter() - t0) * 1000)
        out: Dict[str, Any] = {"name": name or host, "ok": ok, "days": days, "ms": ms, "host": host, "port": port}
        if err:
            out["error"] = err
        return out
    except Exception as e:
        ms = int((time.perf_counter() - t0) * 1000)
        base = hostport.split(":")[0] if ":" in hostport else hostport
        return {"name": name or base, "ok": False, "days": None, "ms": ms, "target": hostport, "error": str(e)}


def _dns_query(domain: str, rtype: str, timeout_sec: int) -> Tuple[bool, Optional[int], Optional[str]]:
    res = dns.resolver.Resolver()
    res.lifetime = timeout_sec
    ans = res.resolve(domain, rtype)
    return True, len(ans), None


async def _check_dns(name: str, q: str, timeout_sec: int) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        parts = q.split()
        domain = parts[0].strip()
        rtype = (parts[1].strip().upper() if len(parts) > 1 else "A")
        ok, count, _ = await asyncio.to_thread(_dns_query, domain, rtype, timeout_sec)
        ms = int((time.perf_counter() - t0) * 1000)
        return {"name": name or domain, "ok": ok, "rtype": rtype, "count": count, "ms": ms, "domain": domain}
    except Exception as e:
        ms = int((time.perf_counter() - t0) * 1000)
        domain = q.split()[0] if q else q
        return {"name": name or domain, "ok": False, "rtype": None, "count": None, "ms": ms, "query": q, "error": str(e)}


def _rollup_http(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    up = sum(1 for x in items if x.get("ok"))
    total = len(items)
    state = "OK" if total > 0 and up == total else ("DOWN" if up == 0 and total > 0 else "PARTIAL")
    return {"state": state, "up": up, "total": total, "items": items}


def _rollup_tls(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    ok_items = [x for x in items if x.get("ok")]
    bad = len(items) - len(ok_items)
    days_list: List[int] = []
    for x in ok_items:
        d = x.get("days")
        if isinstance(d, int):
            days_list.append(d)
    min_days = min(days_list) if days_list else None
    state = "OK" if bad == 0 else ("DOWN" if len(ok_items) == 0 else "PARTIAL")
    return {"state": state, "min_days": min_days, "bad": bad, "total": len(items), "items": items}


def _rollup_dns(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    up = sum(1 for x in items if x.get("ok"))
    total = len(items)
    state = "OK" if total > 0 and up == total else ("DOWN" if up == 0 and total > 0 else "PARTIAL")
    return {"state": state, "up": up, "total": total, "items": items}


async def get_infra_summary(settings) -> Dict[str, Any]:
    now = time.time()
    if _cache.value is not None and (now - _cache.ts) < max(1, _cache.ttl):
        return _cache.value

    timeout_sec = int(getattr(settings, "INFRA_TIMEOUT_SEC", 3))
    ttl = int(getattr(settings, "INFRA_CACHE_TTL_SEC", 10))

    http_targets = _parse_targets(getattr(settings, "INFRA_HTTP_TARGETS", ""))
    tls_targets = _parse_targets(getattr(settings, "INFRA_TLS_TARGETS", ""))
    dns_targets = _parse_targets(getattr(settings, "INFRA_DNS_TARGETS", ""))

    async with aiohttp.ClientSession() as session:
        http_tasks = [_check_http(session, n, v, timeout_sec) for n, v in http_targets]
        tls_tasks = [_check_tls(n, v, timeout_sec) for n, v in tls_targets]
        dns_tasks = [_check_dns(n, v, timeout_sec) for n, v in dns_targets]

        http_items = await asyncio.gather(*http_tasks) if http_tasks else []
        tls_items = await asyncio.gather(*tls_tasks) if tls_tasks else []
        dns_items = await asyncio.gather(*dns_tasks) if dns_tasks else []

    payload: Dict[str, Any] = {
        "ts": int(now),
        "http": _rollup_http(http_items),
        "tls": _rollup_tls(tls_items),
        "dns": _rollup_dns(dns_items),
    }

    _cache.ts = now
    _cache.ttl = ttl
    _cache.value = payload
    return payload
