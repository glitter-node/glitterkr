"""
app.core.db Docstring
"""
from __future__ import annotations

import os
from typing import Any, Generator

from dotenv import load_dotenv
from sqlalchemy import create_engine, event
from sqlalchemy.engine.url import make_url
from sqlalchemy.orm import DeclarativeBase, sessionmaker

import data.config._conf_ as const


class Base(DeclarativeBase):
    pass


if not os.getenv("DATABASE_URL") and os.path.exists(const.GKR_ENV):
    # Keep precedence as ENV > .env > defaults.
    load_dotenv(const.GKR_ENV, override=False)

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is not set")

pool_size = int(os.getenv("DB_POOL_SIZE", "5"))
max_overflow = int(os.getenv("DB_MAX_OVERFLOW", "5"))
pool_timeout = int(os.getenv("DB_POOL_TIMEOUT", "30"))
pool_recycle = int(os.getenv("DB_POOL_RECYCLE", "1800"))

_url = make_url(DATABASE_URL)
_is_mysql = _url.drivername.startswith("mysql")

engine_kwargs: dict[str, Any] = dict(
    pool_pre_ping=True,
    pool_size=pool_size,
    max_overflow=max_overflow,
    pool_timeout=pool_timeout,
    pool_recycle=pool_recycle,
    pool_use_lifo=True,
    future=True,
)
if _is_mysql:
    engine_kwargs["connect_args"] = {"charset": "utf8mb4", "init_command": "SET time_zone = '+09:00'"}

engine = create_engine(DATABASE_URL, **engine_kwargs)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    bind=engine,
    future=True,
)

if _is_mysql:
    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("SET time_zone = '+09:00'")
        cursor.execute("SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci")
        cursor.close()

def get_db() -> Generator:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
