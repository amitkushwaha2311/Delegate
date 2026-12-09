"""Database engine, configuration, and session management for DELEGATE-X."""
from __future__ import annotations

import os
from typing import Any, Dict

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

DEFAULT_DATABASE_URL = "sqlite:///./delegate_x.db"


class StorageUnavailableError(Exception):
    """Raised when the persistence backend cannot be reached or fails."""


def normalize_database_url(raw_url: str) -> str:
    url = raw_url.strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def get_database_url() -> str:
    raw = os.getenv("DATABASE_URL") or os.getenv("DELEGATE_X_DATABASE_URL")
    if not raw or not raw.strip():
        return DEFAULT_DATABASE_URL
    return normalize_database_url(raw)


def create_db_engine(database_url: str | None = None) -> Engine:
    url = normalize_database_url(database_url) if database_url else get_database_url()
    connect_args: Dict[str, Any] = {}
    engine_kwargs: Dict[str, Any] = {"future": True}

    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    else:
        engine_kwargs["pool_pre_ping"] = True

    engine = create_engine(url, connect_args=connect_args, **engine_kwargs)

    if url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

