from __future__ import annotations

from app.core.eventing import ensure_eventing_tables


def main() -> int:
    ensure_eventing_tables()
    print("eventing tables ensured")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
