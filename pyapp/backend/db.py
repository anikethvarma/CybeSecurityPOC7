import sqlite3
from pathlib import Path
from typing import Generator

from sqlalchemy import event
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import NullPool
from sqlmodel import SQLModel, Session, create_engine

from .settings import settings

ENGINE_KWARGS = {"echo": False}
if settings.db_url.startswith("sqlite:///"):
    ENGINE_KWARGS["connect_args"] = {"check_same_thread": False, "timeout": 30}
    ENGINE_KWARGS["poolclass"] = NullPool
else:
    ENGINE_KWARGS["pool_pre_ping"] = True

engine = create_engine(settings.db_url, **ENGINE_KWARGS)


@event.listens_for(engine, "connect")
def configure_sqlite_connection(dbapi_connection, _connection_record):
    if not settings.db_url.startswith("sqlite:///"):
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA busy_timeout=10000;")
        cursor.execute("PRAGMA temp_store=MEMORY;")
    finally:
        cursor.close()


def init_db():
    from . import models  # noqa: F401

    try:
        SQLModel.metadata.create_all(engine)
    except OperationalError as exc:
        if "already exists" not in str(exc).lower():
            raise
    apply_migrations()
    apply_sql_seed()


def apply_migrations():
    if not settings.db_url.startswith("sqlite:///"):
        return

    db_path = settings.db_url.replace("sqlite:///", "")
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    try:
        ensure_column(cur, "detection", "decision_trace", "TEXT")
        ensure_column(cur, "detection", "observed_at", "TEXT")
        ensure_column(cur, "detection", "template_hash", "TEXT")
        ensure_column(cur, "detection", "service_name", "TEXT")
        ensure_column(cur, "detection", "source_engine", "TEXT")
        ensure_column(cur, "detection", "run_id", "INTEGER")
        ensure_column(cur, "event", "source_ip", "TEXT")
        ensure_column(cur, "event", "event_timestamp", "TEXT")
        ensure_column(cur, "event", "service_name", "TEXT")
        ensure_column(cur, "event", "template_hash", "TEXT")
        ensure_column(cur, "event", "review_signature", "TEXT")
        ensure_column(cur, "event", "feature_json", "TEXT")
        ensure_column(cur, "event", "run_id", "INTEGER")
        ensure_column(cur, "event", "analysis_state", "TEXT DEFAULT 'non-threat'")
        ensure_column(cur, "event", "review_task_id", "INTEGER")
        ensure_column(cur, "event", "anomaly_score", "REAL")
        ensure_column(cur, "event", "analysis_summary", "TEXT")
        ensure_column(cur, "agentrun", "run_key", "TEXT")
        conn.commit()
    finally:
        conn.close()


def apply_sql_seed():
    if not settings.db_url.startswith("sqlite:///"):
        return

    db_path = settings.db_url.replace("sqlite:///", "")
    seed_path = Path(__file__).resolve().parent / "sql" / "threat_catalog_seed.sql"
    if not seed_path.exists():
        return
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(seed_path.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()


def ensure_column(cur, table: str, column: str, column_sql: str):
    cur.execute(f"PRAGMA table_info({table})")
    cols = [row[1] for row in cur.fetchall()]
    if column not in cols:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_sql}")


def get_session() -> Generator[Session, None, None]:
    with Session(engine) as session:
        yield session
