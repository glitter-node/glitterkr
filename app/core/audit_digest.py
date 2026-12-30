from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

UPSERT_DIGEST_SQL = """
INSERT INTO audit_digest_5m (
  bucket_start,
  event_type,
  ip,
  user_id,
  path,
  ip_key,
  user_id_key,
  path_key,
  count,
  last_seen_at
)
SELECT
  FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(created_at) / 300) * 300) AS bucket_start,
  event_type,
  ip,
  user_id,
  path,
  COALESCE(ip, '') AS ip_key,
  COALESCE(user_id, 0) AS user_id_key,
  COALESCE(path, '') AS path_key,
  COUNT(*) AS count,
  MAX(created_at) AS last_seen_at
FROM audit_log
WHERE created_at >= :start_time AND created_at < :end_time
GROUP BY
  bucket_start,
  event_type,
  ip_key,
  user_id_key,
  path_key,
  ip,
  user_id,
  path
ON DUPLICATE KEY UPDATE
  count = VALUES(count),
  last_seen_at = GREATEST(last_seen_at, VALUES(last_seen_at)),
  ip = VALUES(ip),
  user_id = VALUES(user_id),
  path = VALUES(path)
"""

TIMELINE_SQL = """
SELECT
  bucket_start,
  event_type,
  SUM(count) AS total
FROM audit_digest_5m
WHERE bucket_start >= :start_time
GROUP BY bucket_start, event_type
ORDER BY bucket_start ASC, event_type ASC
"""

TOP_IPS_SQL = """
SELECT
  ip,
  ip_key,
  event_type,
  SUM(count) AS total,
  MAX(last_seen_at) AS last_seen_at
FROM audit_digest_5m
WHERE bucket_start >= :start_time
  AND event_type IN ('media_signature_invalid', 'sensitive_path_blocked', 'rate_limit_triggered')
GROUP BY ip, ip_key, event_type
ORDER BY total DESC, last_seen_at DESC
LIMIT 20
"""

TOP_USERS_SQL = """
SELECT
  user_id,
  user_id_key,
  event_type,
  SUM(count) AS total,
  MAX(last_seen_at) AS last_seen_at
FROM audit_digest_5m
WHERE bucket_start >= :start_time
  AND event_type IN ('login_fail', 'refresh_fail')
GROUP BY user_id, user_id_key, event_type
ORDER BY total DESC, last_seen_at DESC
LIMIT 20
"""

TOP_PATHS_SQL = """
SELECT
  path,
  path_key,
  event_type,
  SUM(count) AS total,
  MAX(last_seen_at) AS last_seen_at
FROM audit_digest_5m
WHERE bucket_start >= :start_time
  AND event_type IN ('sensitive_path_blocked', 'media_signature_invalid')
GROUP BY path, path_key, event_type
ORDER BY total DESC, last_seen_at DESC
LIMIT 20
"""

RULE_A_SQL = """
SELECT
  ip_key,
  event_type,
  SUM(count) AS total_5m
FROM audit_digest_5m
WHERE bucket_start >= :start_time
  AND event_type IN ('media_signature_invalid', 'sensitive_path_blocked')
  AND ip_key <> ''
GROUP BY ip_key, event_type
HAVING total_5m >= :threshold
ORDER BY total_5m DESC, ip_key ASC
"""

RULE_B_SQL = """
SELECT
  user_id_key,
  SUM(count) AS total_10m
FROM audit_digest_5m
WHERE bucket_start >= :start_time
  AND event_type = 'login_fail'
  AND user_id_key <> 0
GROUP BY user_id_key
HAVING total_10m >= :threshold
ORDER BY total_10m DESC, user_id_key ASC
"""

RULE_C_SQL = """
SELECT
  COALESCE(SUM(CASE WHEN event_type = 'rate_limit_triggered' THEN count ELSE 0 END), 0) AS rate_limit_triggered_10m,
  COALESCE(SUM(CASE WHEN event_type = 'ip_block_triggered' THEN count ELSE 0 END), 0) AS ip_block_triggered_10m
FROM audit_digest_5m
WHERE bucket_start >= :start_time
  AND event_type IN ('rate_limit_triggered', 'ip_block_triggered')
"""


def floor_to_5m(dt: datetime) -> datetime:
    return dt.replace(minute=(dt.minute // 5) * 5, second=0, microsecond=0)


def build_digest_rows(audit_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in audit_rows:
        created_at = row.get("created_at")
        if not isinstance(created_at, datetime):
            continue
        event_type = str(row.get("event_type") or "").strip()
        if not event_type:
            continue
        ip = row.get("ip")
        user_id = row.get("user_id")
        path = row.get("path")
        ip_key = str(ip or "")
        user_id_key = int(user_id or 0)
        path_key = str(path or "")
        bucket_start = floor_to_5m(created_at)
        key = (bucket_start, event_type, ip_key, user_id_key, path_key)
        item = grouped.get(key)
        if item is None:
            grouped[key] = {
                "bucket_start": bucket_start,
                "event_type": event_type,
                "ip": ip,
                "user_id": user_id,
                "path": path,
                "ip_key": ip_key,
                "user_id_key": user_id_key,
                "path_key": path_key,
                "count": 1,
                "last_seen_at": created_at,
            }
            continue
        item["count"] = int(item["count"]) + 1
        if created_at > item["last_seen_at"]:
            item["last_seen_at"] = created_at
    out = list(grouped.values())
    out.sort(
        key=lambda r: (
            r["bucket_start"],
            r["event_type"],
            r["ip_key"],
            r["user_id_key"],
            r["path_key"],
        )
    )
    return out


def build_timeline_buckets(
    rows: list[dict[str, Any]],
    *,
    now: datetime,
    minutes: int = 60,
) -> list[dict[str, Any]]:
    start_time = floor_to_5m(now - timedelta(minutes=minutes))
    end_time = floor_to_5m(now)
    bucket_index: dict[datetime, dict[str, int]] = defaultdict(dict)
    for row in rows:
        bucket_start = row.get("bucket_start")
        if not isinstance(bucket_start, datetime):
            continue
        event_type = str(row.get("event_type") or "")
        total = int(row.get("total") or row.get("count") or 0)
        if not event_type or total <= 0:
            continue
        current = int(bucket_index[bucket_start].get(event_type, 0))
        bucket_index[bucket_start][event_type] = current + total
    out: list[dict[str, Any]] = []
    cursor = start_time
    while cursor <= end_time:
        out.append(
            {
                "bucket_start": cursor.strftime("%Y-%m-%d %H:%M:%S"),
                "counts": dict(bucket_index.get(cursor, {})),
            }
        )
        cursor = cursor + timedelta(minutes=5)
    return out


def run_digest_upsert(db: Session, *, start_time: datetime, end_time: datetime) -> None:
    db.execute(text(UPSERT_DIGEST_SQL), {"start_time": start_time, "end_time": end_time})
    db.commit()


def load_audit_digest_dashboard(
    db: Session,
    *,
    now: datetime,
    threshold_rule_a: int,
    threshold_rule_b: int,
    threshold_rule_c: int,
) -> dict[str, Any]:
    start_60m = now - timedelta(minutes=60)
    start_10m = now - timedelta(minutes=10)
    start_5m = now - timedelta(minutes=5)
    timeline_rows = [
        dict(row._mapping)
        for row in db.execute(text(TIMELINE_SQL), {"start_time": start_60m}).all()
    ]
    top_ips = [
        dict(row._mapping)
        for row in db.execute(text(TOP_IPS_SQL), {"start_time": start_60m}).all()
    ]
    top_users = [
        dict(row._mapping)
        for row in db.execute(text(TOP_USERS_SQL), {"start_time": start_60m}).all()
    ]
    top_paths = [
        dict(row._mapping)
        for row in db.execute(text(TOP_PATHS_SQL), {"start_time": start_60m}).all()
    ]
    rule_a = [
        dict(row._mapping)
        for row in db.execute(
            text(RULE_A_SQL),
            {"start_time": start_5m, "threshold": int(threshold_rule_a)},
        ).all()
    ]
    rule_b = [
        dict(row._mapping)
        for row in db.execute(
            text(RULE_B_SQL),
            {"start_time": start_10m, "threshold": int(threshold_rule_b)},
        ).all()
    ]
    rule_c_row = db.execute(text(RULE_C_SQL), {"start_time": start_10m}).mappings().first()
    rule_c = {
        "rate_limit_triggered_10m": int((rule_c_row or {}).get("rate_limit_triggered_10m", 0)),
        "ip_block_triggered_10m": int((rule_c_row or {}).get("ip_block_triggered_10m", 0)),
        "threshold": int(threshold_rule_c),
        "triggered": (
            int((rule_c_row or {}).get("rate_limit_triggered_10m", 0)) >= int(threshold_rule_c)
            or int((rule_c_row or {}).get("ip_block_triggered_10m", 0)) >= int(threshold_rule_c)
        ),
    }
    timeline = build_timeline_buckets(timeline_rows, now=now, minutes=60)
    return {
        "timeline": {"buckets": timeline},
        "top_ips": top_ips,
        "top_users": top_users,
        "top_paths": top_paths,
        "anomalies": {"rule_a": rule_a, "rule_b": rule_b, "rule_c": rule_c},
    }
