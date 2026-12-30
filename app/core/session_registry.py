"""
app.core.session_registry Docstring
"""
import asyncio
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


@dataclass
class SessionEntry:
    queue: asyncio.Queue
    last_seen: float
    ip: str

class SessionRegistry:
    def __init__(
        self,
        session_ttl_sec: int,
        sweep_interval_sec: int,
        max_sessions_total: int,
        max_sessions_per_ip: int,
        max_queue_size: int,
        drop_policy: str,
        max_message_bytes: int,
    ):
        self.session_ttl_sec = session_ttl_sec
        self.sweep_interval_sec = sweep_interval_sec
        self.max_sessions_total = max_sessions_total
        self.max_sessions_per_ip = max_sessions_per_ip
        self.max_queue_size = max_queue_size
        self.drop_policy = drop_policy
        self.max_message_bytes = max_message_bytes
        self._lock = asyncio.Lock()
        self._sessions: Dict[str, SessionEntry] = {}
        self._ip_counts: Dict[str, int] = {}
        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()

    async def start(self) -> None:
        if self._task is not None:
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._sweeper())

    async def stop(self) -> None:
        if self._task is None:
            return
        self._stop_event.set()
        try:
            await self._task
        finally:
            self._task = None

    async def ensure_session(self, session_id: str, ip: str) -> asyncio.Queue:
        now = time.time()
        async with self._lock:
            existing = self._sessions.get(session_id)
            if existing is not None:
                existing.last_seen = now
                return existing.queue

            if len(self._sessions) >= self.max_sessions_total:
                await self._evict_lru_locked(1)

            ip_count = self._ip_counts.get(ip, 0)
            if ip_count >= self.max_sessions_per_ip:
                raise PermissionError("too_many_sessions_for_ip")

            q: asyncio.Queue = asyncio.Queue(maxsize=self.max_queue_size)
            self._sessions[session_id] = SessionEntry(queue=q, last_seen=now, ip=ip)
            self._ip_counts[ip] = ip_count + 1
            return q

    async def touch(self, session_id: str) -> None:
        now = time.time()
        async with self._lock:
            entry = self._sessions.get(session_id)
            if entry is not None:
                entry.last_seen = now

    async def remove_session(self, session_id: str) -> None:
        async with self._lock:
            entry = self._sessions.pop(session_id, None)
            if entry is None:
                return
            ip = entry.ip
            c = self._ip_counts.get(ip, 0)
            if c <= 1:
                self._ip_counts.pop(ip, None)
            else:
                self._ip_counts[ip] = c - 1

    async def publish(self, session_id: str, payload: Any) -> bool:
        if isinstance(payload, (bytes, bytearray)) and len(payload) > self.max_message_bytes:
            return False
        if isinstance(payload, str) and len(payload.encode("utf-8")) > self.max_message_bytes:
            return False

        async with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return False
            entry.last_seen = time.time()
            q = entry.queue
            if q.full():
                if self.drop_policy == "drop_oldest":
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        return False
                else:
                    return False
            try:
                q.put_nowait(payload)
                return True
            except asyncio.QueueFull:
                return False

    async def _sweeper(self) -> None:
        while not self._stop_event.is_set():
            await asyncio.sleep(self.sweep_interval_sec)
            await self._purge_expired()

    async def _purge_expired(self) -> None:
        now = time.time()
        expired: Tuple[str, ...] = ()
        async with self._lock:
            ttl = self.session_ttl_sec
            expired = tuple(
                sid for sid, e in self._sessions.items()
                if (now - e.last_seen) > ttl
            )
        for sid in expired:
            await self.remove_session(sid)

    async def _evict_lru_locked(self, count: int) -> None:
        items = list(self._sessions.items())
        items.sort(key=lambda x: x[1].last_seen)
        victims = [sid for sid, _ in items[:count]]
        for sid in victims:
            entry = self._sessions.pop(sid, None)
            if entry is None:
                continue
            ip = entry.ip
            c = self._ip_counts.get(ip, 0)
            if c <= 1:
                self._ip_counts.pop(ip, None)
            else:
                self._ip_counts[ip] = c - 1
