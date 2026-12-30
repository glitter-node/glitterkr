from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any

from sqlalchemy import and_, select, text
from sqlalchemy.orm import Session

import data.config._conf_ as const
from app.core.models import AuditBlockCandidate, AuditDigest5m

EVENT_TYPES_STABLE = "login_fail,media_signature_invalid,sensitive_path_blocked,rate_limit_triggered"
WINDOWS_DEFAULT = (600, 3600)

COMPUTE_CANDIDATES_SQL = """
INSERT INTO audit_block_candidates (
  ip_key,
  window_seconds,
  event_types,
  hit_count,
  first_seen_at,
  last_seen_at,
  score,
  status,
  decided_by_user_id,
  decided_at,
  note,
  rule_key
)
SELECT
  ip_key,
  :window_seconds AS window_seconds,
  :event_types AS event_types,
  (
    SUM(CASE WHEN event_type = 'media_signature_invalid' THEN count ELSE 0 END) +
    SUM(CASE WHEN event_type = 'sensitive_path_blocked' THEN count ELSE 0 END) +
    SUM(CASE WHEN event_type = 'login_fail' THEN count ELSE 0 END) +
    SUM(CASE WHEN event_type = 'rate_limit_triggered' THEN count ELSE 0 END)
  ) AS hit_count,
  MIN(bucket_start) AS first_seen_at,
  MAX(last_seen_at) AS last_seen_at,
  (
    SUM(CASE WHEN event_type = 'media_signature_invalid' THEN count ELSE 0 END) * 3 +
    SUM(CASE WHEN event_type = 'sensitive_path_blocked' THEN count ELSE 0 END) * 2 +
    SUM(CASE WHEN event_type = 'login_fail' THEN count ELSE 0 END) +
    SUM(CASE WHEN event_type = 'rate_limit_triggered' THEN count ELSE 0 END)
  ) AS score,
  'open' AS status,
  NULL AS decided_by_user_id,
  NULL AS decided_at,
  NULL AS note,
  CONCAT(ip_key, '|', :window_seconds, '|', :event_types) AS rule_key
FROM audit_digest_5m
WHERE bucket_start >= :window_start
  AND ip_key <> ''
  AND event_type IN ('media_signature_invalid', 'sensitive_path_blocked', 'login_fail', 'rate_limit_triggered')
GROUP BY ip_key
HAVING score >= :threshold
ON DUPLICATE KEY UPDATE
  event_types = VALUES(event_types),
  hit_count = VALUES(hit_count),
  first_seen_at = LEAST(first_seen_at, VALUES(first_seen_at)),
  last_seen_at = VALUES(last_seen_at),
  score = VALUES(score),
  window_seconds = VALUES(window_seconds)
"""

EXPIRE_CANDIDATES_SQL = """
UPDATE audit_block_candidates
SET
  status = 'expired',
  decided_at = :now_time,
  note = CASE WHEN note IS NULL OR note = '' THEN 'expired_by_policy' ELSE note END
WHERE status = 'open'
  AND last_seen_at < :cutoff
"""

EVIDENCE_SQL = """
SELECT
  bucket_start,
  event_type,
  SUM(count) AS total
FROM audit_digest_5m
WHERE ip_key = :ip_key
  AND bucket_start >= :window_start
GROUP BY bucket_start, event_type
ORDER BY bucket_start DESC, event_type ASC
"""

UPDATE_OPEN_PRIORITY_SQL = """
UPDATE audit_block_candidates
SET priority = CASE WHEN score >= 100 THEN 1 ELSE 0 END
WHERE status = 'open'
"""


def _make_rule_key(ip_key: str, window_seconds: int, event_types: str) -> str:
    return f"{ip_key}|{int(window_seconds)}|{event_types}"


def _is_private_or_local_ip(ip_txt: str) -> bool:
    try:
        obj = ip_address(ip_txt)
    except ValueError:
        return False
    nets = (
        ip_network("10.0.0.0/8"),
        ip_network("172.16.0.0/12"),
        ip_network("192.168.0.0/16"),
        ip_network("127.0.0.0/8"),
    )
    return any(obj in net for net in nets)


def _load_blocked_values(path: str) -> list[str]:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        loaded = json.load(f)
    if not isinstance(loaded, list):
        return []
    out: list[str] = []
    for item in loaded:
        txt = str(item).strip()
        if txt:
            out.append(txt)
    return out


def _ip_already_blocked(ip_txt: str, blocked_values: list[str]) -> bool:
    try:
        ip_obj = ip_address(ip_txt)
    except ValueError:
        return False
    for item in blocked_values:
        try:
            if ip_obj in ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


def add_ip_to_blocked_storage(ip_txt: str) -> bool:
    ip_value = (ip_txt or "").strip()
    if not ip_value:
        raise RuntimeError("invalid_ip")
    try:
        ip_address(ip_value)
    except ValueError as exc:
        raise RuntimeError(f"invalid_ip:{ip_value}") from exc
    items = getattr(const, "BLOCK_IP", [])
    if isinstance(items, (list, tuple)):
        if ip_value in [str(v).strip() for v in items]:
            return False
        raise RuntimeError("blocked_storage_not_persisted")
    path = str(items)
    values = _load_blocked_values(path)
    if _ip_already_blocked(ip_value, values):
        return False
    values.append(ip_value)
    values = sorted(set(values))
    base_dir = os.path.dirname(path)
    if base_dir:
        os.makedirs(base_dir, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(values, f, ensure_ascii=False, indent=2)
    return True


def build_candidate_rows(
    digest_rows: list[dict[str, Any]],
    *,
    now: datetime,
    window_seconds: int,
    threshold: int,
) -> list[dict[str, Any]]:
    window_start = now - timedelta(seconds=int(window_seconds))
    grouped: dict[str, dict[str, Any]] = {}
    for row in digest_rows:
        bucket_start = row.get("bucket_start")
        if not isinstance(bucket_start, datetime):
            continue
        if bucket_start < window_start:
            continue
        ip_key = str(row.get("ip_key") or "").strip()
        if not ip_key:
            continue
        event_type = str(row.get("event_type") or "").strip()
        if event_type not in {"media_signature_invalid", "sensitive_path_blocked", "login_fail", "rate_limit_triggered"}:
            continue
        count = int(row.get("count") or row.get("total") or 0)
        if count <= 0:
            continue
        item = grouped.get(ip_key)
        if item is None:
            item = {
                "ip_key": ip_key,
                "first_seen_at": bucket_start,
                "last_seen_at": row.get("last_seen_at") if isinstance(row.get("last_seen_at"), datetime) else bucket_start,
                "c_media": 0,
                "c_path": 0,
                "c_login": 0,
                "c_rate": 0,
            }
            grouped[ip_key] = item
        if bucket_start < item["first_seen_at"]:
            item["first_seen_at"] = bucket_start
        row_last_seen = row.get("last_seen_at")
        if isinstance(row_last_seen, datetime) and row_last_seen > item["last_seen_at"]:
            item["last_seen_at"] = row_last_seen
        if event_type == "media_signature_invalid":
            item["c_media"] += count
        elif event_type == "sensitive_path_blocked":
            item["c_path"] += count
        elif event_type == "login_fail":
            item["c_login"] += count
        elif event_type == "rate_limit_triggered":
            item["c_rate"] += count
    out: list[dict[str, Any]] = []
    for ip_key, item in grouped.items():
        score = item["c_media"] * 3 + item["c_path"] * 2 + item["c_login"] + item["c_rate"]
        hit_count = item["c_media"] + item["c_path"] + item["c_login"] + item["c_rate"]
        if score < int(threshold):
            continue
        out.append(
            {
                "ip_key": ip_key,
                "window_seconds": int(window_seconds),
                "event_types": EVENT_TYPES_STABLE,
                "hit_count": int(hit_count),
                "first_seen_at": item["first_seen_at"],
                "last_seen_at": item["last_seen_at"],
                "score": int(score),
                "rule_key": _make_rule_key(ip_key, int(window_seconds), EVENT_TYPES_STABLE),
            }
        )
    out.sort(key=lambda r: (-int(r["score"]), r["ip_key"]))
    return out


def compute_block_candidates(
    db: Session,
    *,
    now: datetime,
    threshold: int,
    windows: tuple[int, ...] = WINDOWS_DEFAULT,
) -> int:
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        total_changed = _compute_block_candidates_sqlite(db, now=now, threshold=threshold, windows=windows)
        update_open_candidate_priority(db, commit=False)
        db.commit()
        return total_changed
    total_changed = 0
    for window_seconds in windows:
        window_start = now - timedelta(seconds=int(window_seconds))
        result = db.execute(
            text(COMPUTE_CANDIDATES_SQL),
            {
                "window_seconds": int(window_seconds),
                "event_types": EVENT_TYPES_STABLE,
                "window_start": window_start,
                "threshold": int(threshold),
            },
        )
        total_changed += int(result.rowcount or 0)
    update_open_candidate_priority(db, commit=False)
    db.commit()
    return total_changed


def _compute_block_candidates_sqlite(
    db: Session,
    *,
    now: datetime,
    threshold: int,
    windows: tuple[int, ...],
) -> int:
    total_changed = 0
    allowed_events = ("media_signature_invalid", "sensitive_path_blocked", "login_fail", "rate_limit_triggered")
    for window_seconds in windows:
        window_start = now - timedelta(seconds=int(window_seconds))
        rows = db.execute(
            select(
                AuditDigest5m.bucket_start,
                AuditDigest5m.event_type,
                AuditDigest5m.ip_key,
                AuditDigest5m.count,
                AuditDigest5m.last_seen_at,
            ).where(
                and_(
                    AuditDigest5m.bucket_start >= window_start,
                    AuditDigest5m.ip_key != "",
                    AuditDigest5m.event_type.in_(allowed_events),
                )
            )
        ).all()
        digest_rows = [
            {
                "bucket_start": row[0],
                "event_type": row[1],
                "ip_key": row[2],
                "count": int(row[3] or 0),
                "last_seen_at": row[4],
            }
            for row in rows
        ]
        candidate_rows = build_candidate_rows(
            digest_rows,
            now=now,
            window_seconds=int(window_seconds),
            threshold=int(threshold),
        )
        for row in candidate_rows:
            existing = db.execute(
                select(AuditBlockCandidate).where(
                    and_(
                        AuditBlockCandidate.rule_key == row["rule_key"],
                        AuditBlockCandidate.status == "open",
                    )
                )
            ).scalar_one_or_none()
            if existing is None:
                candidate = AuditBlockCandidate(
                    ip_key=row["ip_key"],
                    window_seconds=int(row["window_seconds"]),
                    event_types=str(row["event_types"]),
                    hit_count=int(row["hit_count"]),
                    first_seen_at=row["first_seen_at"],
                    last_seen_at=row["last_seen_at"],
                    score=int(row["score"]),
                    priority=1 if int(row["score"]) >= 100 else 0,
                    status="open",
                    rule_key=str(row["rule_key"]),
                )
                db.add(candidate)
                total_changed += 1
            else:
                existing.window_seconds = int(row["window_seconds"])
                existing.event_types = str(row["event_types"])
                existing.hit_count = int(row["hit_count"])
                if row["first_seen_at"] < existing.first_seen_at:
                    existing.first_seen_at = row["first_seen_at"]
                existing.last_seen_at = row["last_seen_at"]
                existing.score = int(row["score"])
                existing.priority = 1 if int(row["score"]) >= 100 else 0
                db.add(existing)
                total_changed += 1
    return total_changed


def update_open_candidate_priority(
    db: Session,
    *,
    commit: bool = True,
) -> int:
    result = db.execute(text(UPDATE_OPEN_PRIORITY_SQL))
    if commit:
        db.commit()
    return int(result.rowcount or 0)


def expire_old_candidates(
    db: Session,
    *,
    now: datetime,
    expire_hours: int,
) -> int:
    cutoff = now - timedelta(hours=int(expire_hours))
    result = db.execute(
        text(EXPIRE_CANDIDATES_SQL),
        {"now_time": now, "cutoff": cutoff},
    )
    db.commit()
    return int(result.rowcount or 0)


def approve_candidate(
    db: Session,
    *,
    candidate_id: int,
    admin_user_id: int,
) -> AuditBlockCandidate:
    candidate = db.get(AuditBlockCandidate, int(candidate_id))
    if candidate is None:
        raise RuntimeError("candidate_not_found")
    if candidate.status == "approved":
        return candidate
    if candidate.status != "open":
        raise RuntimeError("candidate_not_open")
    add_ip_to_blocked_storage(candidate.ip_key)
    candidate.status = "approved"
    candidate.decided_by_user_id = int(admin_user_id)
    candidate.decided_at = datetime.now()
    if not (candidate.note or "").strip():
        candidate.note = "approved"
    if _is_private_or_local_ip(candidate.ip_key):
        if not (candidate.note or "").strip() or (candidate.note or "").strip() == "approved":
            candidate.note = "private_ip"
    db.add(candidate)
    db.commit()
    db.refresh(candidate)
    return candidate


def reject_candidate(
    db: Session,
    *,
    candidate_id: int,
    admin_user_id: int,
) -> AuditBlockCandidate:
    candidate = db.get(AuditBlockCandidate, int(candidate_id))
    if candidate is None:
        raise RuntimeError("candidate_not_found")
    if candidate.status == "rejected":
        return candidate
    if candidate.status != "open":
        raise RuntimeError("candidate_not_open")
    candidate.status = "rejected"
    candidate.decided_by_user_id = int(admin_user_id)
    candidate.decided_at = datetime.now()
    if not (candidate.note or "").strip():
        candidate.note = "rejected"
    db.add(candidate)
    db.commit()
    db.refresh(candidate)
    return candidate


def list_candidates(
    db: Session,
    *,
    status: str,
    ip_key: str,
    limit: int = 200,
) -> list[AuditBlockCandidate]:
    stmt = select(AuditBlockCandidate)
    status_value = (status or "").strip()
    if status_value:
        stmt = stmt.where(AuditBlockCandidate.status == status_value)
    ip_value = (ip_key or "").strip()
    if ip_value:
        stmt = stmt.where(AuditBlockCandidate.ip_key == ip_value)
    stmt = stmt.order_by(AuditBlockCandidate.priority.desc(), AuditBlockCandidate.last_seen_at.desc()).limit(int(limit))
    return db.execute(stmt).scalars().all()


def load_candidate_evidence(
    db: Session,
    *,
    ip_key: str,
    now: datetime,
) -> list[dict[str, Any]]:
    rows = db.execute(
        text(EVIDENCE_SQL),
        {"ip_key": ip_key, "window_start": now - timedelta(minutes=60)},
    ).all()
    out: list[dict[str, Any]] = []
    for row in rows:
        out.append(
            {
                "bucket_start": row[0],
                "event_type": row[1],
                "total": int(row[2] or 0),
            }
        )
    return out
