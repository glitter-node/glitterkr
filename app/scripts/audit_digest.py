from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta

from app.core.audit_digest import load_audit_digest_dashboard, run_digest_upsert
from app.core.block_candidates import compute_block_candidates, expire_old_candidates
from app.core.db import SessionLocal


def _parse_end_time(value: str) -> datetime:
    raw = (value or "").strip().lower()
    if not raw or raw == "now":
        return datetime.now()
    return datetime.fromisoformat(value.strip())


def _run_window(start_time: datetime, end_time: datetime) -> None:
    with SessionLocal() as db:
        run_digest_upsert(db, start_time=start_time, end_time=end_time)


def _run_rebuild(
    end_time: datetime,
    rebuild_hours: int,
    chunk_hours: int,
    *,
    candidates_enabled: bool,
    threshold: int,
    expire_hours: int,
) -> None:
    begin = end_time - timedelta(hours=int(rebuild_hours))
    cursor = begin
    while cursor < end_time:
        upper = min(cursor + timedelta(hours=int(chunk_hours)), end_time)
        print(f"audit_digest upsert start={cursor.isoformat()} end={upper.isoformat()}")
        _run_window(cursor, upper)
        cursor = upper
    if candidates_enabled:
        with SessionLocal() as db:
            changed = compute_block_candidates(db, now=end_time, threshold=int(threshold))
            expired = expire_old_candidates(db, now=end_time, expire_hours=int(expire_hours))
        print(f"audit_candidates updated={changed} expired={expired}")


def _run_single(
    end_time: datetime,
    hours: int,
    *,
    candidates_enabled: bool,
    threshold: int,
    expire_hours: int,
) -> None:
    start_time = end_time - timedelta(hours=int(hours))
    print(f"audit_digest upsert start={start_time.isoformat()} end={end_time.isoformat()}")
    _run_window(start_time, end_time)
    if candidates_enabled:
        with SessionLocal() as db:
            changed = compute_block_candidates(db, now=end_time, threshold=int(threshold))
            expired = expire_old_candidates(db, now=end_time, expire_hours=int(expire_hours))
        print(f"audit_candidates updated={changed} expired={expired}")


def _show_anomalies(end_time: datetime, threshold_a: int, threshold_b: int, threshold_c: int) -> None:
    with SessionLocal() as db:
        data = load_audit_digest_dashboard(
            db,
            now=end_time,
            threshold_rule_a=int(threshold_a),
            threshold_rule_b=int(threshold_b),
            threshold_rule_c=int(threshold_c),
        )
    print(json.dumps(data.get("anomalies", {}), ensure_ascii=False))


def main() -> int:
    parser = argparse.ArgumentParser(prog="audit_digest")
    parser.add_argument("--hours", type=int, default=2)
    parser.add_argument("--end", type=str, default="now")
    parser.add_argument("--rebuild-hours", type=int, default=0)
    parser.add_argument("--chunk-hours", type=int, default=2)
    parser.add_argument("--candidates", type=str, default="true", choices=["true", "false"])
    parser.add_argument("--threshold", type=int, default=30)
    parser.add_argument("--expire-hours", type=int, default=24)
    parser.add_argument("--show-anomalies", action="store_true")
    parser.add_argument("--rule-a-threshold", type=int, default=30)
    parser.add_argument("--rule-b-threshold", type=int, default=10)
    parser.add_argument("--rule-c-threshold", type=int, default=50)
    args = parser.parse_args()

    try:
        end_time = _parse_end_time(args.end)
    except Exception as exc:
        print(f"invalid --end value: {exc}")
        return 2

    candidates_enabled = str(args.candidates).strip().lower() == "true"
    try:
        if int(args.rebuild_hours) > 0:
            _run_rebuild(
                end_time,
                int(args.rebuild_hours),
                int(args.chunk_hours),
                candidates_enabled=candidates_enabled,
                threshold=int(args.threshold),
                expire_hours=int(args.expire_hours),
            )
        else:
            _run_single(
                end_time,
                int(args.hours),
                candidates_enabled=candidates_enabled,
                threshold=int(args.threshold),
                expire_hours=int(args.expire_hours),
            )
        if args.show_anomalies:
            _show_anomalies(
                end_time,
                int(args.rule_a_threshold),
                int(args.rule_b_threshold),
                int(args.rule_c_threshold),
            )
    except Exception as exc:
        print(f"audit_digest failed: {type(exc).__name__}: {exc}")
        return 2
    print("audit_digest completed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
