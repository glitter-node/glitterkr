"""
app.scripts.purge_upload_grants Docstring
"""
from app.core.public import SessionLocal, purge_upload_grants


def main() -> None:
    with SessionLocal() as db:
        n = purge_upload_grants(db)
    print(f"purged_upload_grants={n}")


if __name__ == "__main__":
    main()
