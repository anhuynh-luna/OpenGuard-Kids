"""Thiết lập SQLAlchemy 2.x và SQLite ở chế độ WAL (Write-Ahead Logging)."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from server.app.core.config import settings


class Base(DeclarativeBase):
    """Base class cho tất cả các ORM model của OGK-Server."""


def _configure_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
    """Bật WAL, khóa ngoại và busy_timeout trên mỗi kết nối SQLite."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute(f"PRAGMA busy_timeout={int(settings.sqlite_busy_timeout_ms)};")
    finally:
        cursor.close()


def _ensure_sqlite_parent_dir(database_url: str) -> None:
    """Tạo thư mục cha cho tệp SQLite nếu chưa tồn tại (bỏ qua :memory:)."""
    prefix = "sqlite:///"
    if not database_url.startswith(prefix):
        return
    raw_path = database_url[len(prefix) :]
    if raw_path == ":memory:" or raw_path.startswith("file:"):
        return
    db_file = Path(raw_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)


def create_ogk_engine(database_url: str | None = None) -> Engine:
    """Khởi tạo SQLAlchemy Engine với cấu hình SQLite WAL mặc định."""
    url = database_url or settings.database_url
    is_sqlite = url.startswith("sqlite:")
    if is_sqlite:
        _ensure_sqlite_parent_dir(url)

    connect_args: dict[str, Any] = {}
    if is_sqlite:
        # Cho phép dùng chung trong luồng FastAPI/SQLAlchemy sync SessionLocal
        connect_args["check_same_thread"] = False

    eng = create_engine(
        url,
        connect_args=connect_args,
        future=True,
        pool_pre_ping=True,
    )

    if is_sqlite:
        event.listen(eng, "connect", _configure_sqlite_pragmas)

    return eng


engine: Engine = create_ogk_engine()
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    class_=Session,
)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency cung cấp phiên làm việc SQLAlchemy."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
