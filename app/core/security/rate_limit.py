# pylint: disable=global-statement,undefined-variable
"""
app.core.security.rate_limit Docstring
"""
import asyncio
import ipaddress
import os
import time
from collections import deque
from typing import TYPE_CHECKING, Any, Deque, Dict, Optional

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.ip_resolver import get_client_ip
from app.core.security.blocked import raise_rate_limit_block

try:
    from redis.asyncio import from_url as redis_from_url
except Exception:
    redis_from_url = None

if TYPE_CHECKING:
    from redis.asyncio.client import Redis as RedisClient
else:
    RedisClient = Any

_LOCK = asyncio.Lock()
_BUCKETS: Dict[str, Deque[float]] = {}
_REDIS: Any = None

def _valid_ip(ip: str) -> str:
    ip = (ip or "").strip()
    if not ip:
        return ""
    try:
        ipaddress.ip_address(ip)
        return ip
    except ValueError:
        return ""

def client_ip(request: Request) -> str:
    return _valid_ip(get_client_ip(request))

def _rl_storage() -> str:
    v = (os.getenv("RL_STORAGE") or "").strip().lower()
    return v if v in ("memory", "redis") else "redis"

def _redis_prefix() -> str:
    v = (os.getenv("RL_REDIS_PREFIX") or "").strip()
    return v if v else "rl"

def _redis_url() -> str:
    return (os.getenv("REDIS_URL") or "").strip()

async def _get_redis() -> Any:
    global _REDIS
    if _rl_storage() != "redis":
        return None
    if redis_from_url is None:
        return None
    url = _redis_url()
    if not url:
        return None
    if _REDIS is None:
        _REDIS = redis_from_url(url, encoding="utf-8", decode_responses=True)
    return _REDIS

_REDIS_LUA = """local key=KEYS[1]
local now=ARGV[1]
local window=ARGV[2]
local limit=ARGV[3]
local cutoff=now-window
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local n=redis.call('ZCARD', key)
if n >= tonumber(limit) then
  return 0
end
redis.call('ZADD', key, now, now)
redis.call('EXPIRE', key, math.ceil(window))
return 1
"""

async def enforce(
    scope: str,
    key: str,
    limit: int,
    window_sec: int,
    request: Request | None = None,
    db: Session | None = None,
) -> None:
    now = time.time()
    redis_cli = await _get_redis()
    if redis_cli is not None:
        k = f"{_redis_prefix()}:{scope}:{key}"
        ok = await redis_cli.eval(_REDIS_LUA, 1, k, now, float(window_sec), int(limit))
        if int(ok) == 1:
            return
        raise_rate_limit_block(
            retry_after_sec=window_sec,
            request=request,
            scope=scope,
            key=key,
            db=db,
        )
    bucket_key = f"{scope}:{key}"
    async with _LOCK:
        dq = _BUCKETS.get(bucket_key)
        if dq is None:
            dq = deque()
            _BUCKETS[bucket_key] = dq
        cutoff = now - float(window_sec)
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= int(limit):
            raise_rate_limit_block(
                retry_after_sec=window_sec,
                request=request,
                scope=scope,
                key=key,
                db=db,
            )
        dq.append(now)

def _env_int(name: str, default: int) -> int:
    raw = (os.getenv(name) or "").strip()
    try:
        v = int(raw)
        return v if v > 0 else default
    except ValueError:
        return default

async def public_post_rate_limit(request: Request) -> None:
    limit = _env_int("RL_PUBLIC_POST_LIMIT", 20)
    window_sec = _env_int("RL_PUBLIC_POST_WINDOW_SEC", 60)
    ip = client_ip(request)
    scope = f"public_post:{request.url.path}"
    await enforce(scope=scope, key=ip, limit=limit, window_sec=window_sec, request=request)

def PublicPostRateLimit() -> None:
    return Depends(public_post_rate_limit)
