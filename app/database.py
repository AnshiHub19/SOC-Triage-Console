"""Database configuration and session management."""

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, declarative_base
from pathlib import Path
import os

# Default: project data/ directory. Override with SOC_DB_PATH env var.
# Falls back to /tmp when the chosen path is not writable (e.g. some overlay mounts).
_DEFAULT = Path(__file__).resolve().parent.parent / "data" / "soc_triage.db"
_ENV = os.environ.get("SOC_DB_PATH")
_CANDIDATES = [Path(_ENV)] if _ENV else [_DEFAULT, Path("/tmp/soc_triage_console.db")]


def _pick_db_path() -> Path:
    for path in _CANDIDATES:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # quick write probe
            probe = path.parent / ".soc_db_probe"
            probe.write_text("1")
            probe.unlink(missing_ok=True)
            return path
        except OSError:
            continue
    return Path("/tmp/soc_triage_console.db")


DB_PATH = _pick_db_path()
DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},
    echo=False,
)


@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    """Dependency that yields a database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all tables."""
    from app import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
