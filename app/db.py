"""SQLite connection and migration helpers.

Every connection turns on foreign keys (CLAUDE.md section 9). Migrations are
plain numbered .sql files in app/migrations, applied in order and recorded in
schema_version so the student can explain every constraint in the viva.
"""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def utc_now() -> str:
    """Current time as UTC ISO-8601 text, the format used in every table."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def to_utc_text(value: str) -> str:
    """Normalise an ISO-8601 time with an explicit zone to the stored UTC form.

    Stored times are compared as text, so every one must use the same format.
    A time without a zone is refused rather than guessed.
    """
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"time {value!r} has no time zone")
    return dt.astimezone(timezone.utc).isoformat()


def connect(path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def current_version(conn: sqlite3.Connection) -> int:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_version ("
        " version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    row = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()
    return row[0] or 0


def latest_version() -> int:
    """The newest migration shipped with this code."""
    return max(int(p.name[:4]) for p in MIGRATIONS_DIR.glob("[0-9][0-9][0-9][0-9]_*.sql"))


def migrate(conn: sqlite3.Connection) -> list[int]:
    """Apply every migration newer than the recorded version. Returns versions applied."""
    applied = []
    have = current_version(conn)
    for sql_file in sorted(MIGRATIONS_DIR.glob("[0-9][0-9][0-9][0-9]_*.sql")):
        version = int(sql_file.name[:4])
        if version <= have:
            continue
        script = sql_file.read_text(encoding="utf-8")
        # executescript commits first, so wrap the file in its own transaction.
        try:
            conn.executescript(
                "BEGIN;\n" + script +
                f"\nINSERT INTO schema_version (version, applied_at) VALUES ({version}, '{utc_now()}');\nCOMMIT;"
            )
        except sqlite3.Error:
            # A failed migration must leave the database exactly as it was.
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        applied.append(version)
    return applied
