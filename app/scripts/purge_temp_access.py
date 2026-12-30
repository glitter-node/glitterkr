"""
app.scripts.purge_temp_access Docstring
"""
import os

from app.core.public import SessionLocal, purge_temp_access


def main() -> None:
    with SessionLocal() as db:
        n = purge_temp_access(db)
    print(f"purged_temp_access={n}")

if __name__ == "__main__":
    main()
