"""Database engine, session management, and initialization helpers."""

from collections.abc import Generator
from pathlib import Path
from threading import Lock

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.config import PROJECT_ROOT, get_settings
from backend.app.db.base import Base

_engine_lock = Lock()
_engine: Engine | None = None
_engine_url: str | None = None
_session_factory: sessionmaker[Session] | None = None


def _is_sqlite_file_url(url: URL) -> bool:
    """Return True when the URL points to a filesystem-backed SQLite database."""

    return (
        url.drivername.startswith("sqlite")
        and bool(url.database)
        and url.database != ":memory:"
        and not url.database.startswith("file:")
    )


def resolve_database_url(raw_url: str) -> URL:
    """Resolve relative SQLite paths against the repository root.

    Returning a SQLAlchemy URL object avoids string-escaping problems on
    Windows when project paths contain spaces.
    """

    url = make_url(raw_url)
    if _is_sqlite_file_url(url):
        assert url.database is not None
        db_path = Path(url.database)
        if not db_path.is_absolute():
            db_path = (PROJECT_ROOT / db_path).resolve()
        return url.set(database=str(db_path))
    return url


def ensure_sqlite_parent_dir(url: URL) -> None:
    """Ensure the parent folder exists for filesystem-backed SQLite databases."""

    if _is_sqlite_file_url(url):
        assert url.database is not None
        Path(url.database).parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(database_url: str | URL) -> Engine:
    """Create a configured SQLAlchemy engine for the given database URL."""

    url = resolve_database_url(database_url) if isinstance(database_url, str) else database_url
    is_sqlite = url.drivername.startswith("sqlite")
    engine_kwargs: dict[str, object] = {}

    if is_sqlite:
        # FastAPI handles sync routes in a threadpool, so SQLite needs this flag.
        engine_kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
        if not url.database or url.database == ":memory:":
            # Share one in-memory database across threads during tests.
            engine_kwargs["poolclass"] = StaticPool

    engine = create_engine(url, **engine_kwargs)

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: object, _connection_record: object) -> None:
            cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
            finally:
                cursor.close()

    return engine


def get_engine() -> Engine:
    """Return the shared SQLAlchemy engine for the active database URL."""

    global _engine, _engine_url, _session_factory

    raw_url = get_settings().database_url
    with _engine_lock:
        if _engine is None or _engine_url != raw_url:
            if _engine is not None:
                _engine.dispose()
            _engine = create_db_engine(raw_url)
            _engine_url = raw_url
            _session_factory = sessionmaker(
                bind=_engine,
                autoflush=False,
                autocommit=False,
                expire_on_commit=False,
            )
        return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Return the sessionmaker bound to the active engine."""

    get_engine()
    assert _session_factory is not None
    return _session_factory


def dispose_engine() -> None:
    """Close pooled connections and reset cached engine state."""

    global _engine, _engine_url, _session_factory

    with _engine_lock:
        if _engine is not None:
            _engine.dispose()
        _engine = None
        _engine_url = None
        _session_factory = None


def init_db(bind_engine: Engine | None = None) -> None:
    """Create database tables for all registered SQLAlchemy models."""

    # Import models before create_all so table metadata is registered.
    import backend.app.models  # noqa: F401

    target_engine = bind_engine or get_engine()
    ensure_sqlite_parent_dir(target_engine.url)
    Base.metadata.create_all(bind=target_engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a managed SQLAlchemy session."""

    session = get_session_factory()()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
