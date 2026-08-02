from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Iterator

from .errors import CacheError
from .filters import deserialize_extensions, serialize_extensions
from .models import HASH_ALGORITHM, SCHEMA_VERSION, CacheLocation

CACHE_DIR_NAME = ".fileverify"
DB_NAME = "cache.sqlite3"
LOCK_NAME = "lock"


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def cache_location(root: Path) -> CacheLocation:
    root = root.resolve()
    cache_dir = root / CACHE_DIR_NAME
    return CacheLocation(root=root, db_path=cache_dir / DB_NAME, lock_path=cache_dir / LOCK_NAME)


def connect(db_path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode = DELETE")
    connection.execute("PRAGMA synchronous = FULL")
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    return connection


@contextmanager
def open_cache(location: CacheLocation) -> Iterator[sqlite3.Connection]:
    try:
        connection = connect(location.db_path)
    except sqlite3.Error as exc:
        raise CacheError(str(exc)) from exc
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def create_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS cache_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            relative_path TEXT NOT NULL UNIQUE,
            size INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL,
            content_hash BLOB,
            hash_algorithm TEXT NOT NULL,
            hash_status TEXT NOT NULL,
            last_seen_scan_id INTEGER,
            hashed_at TEXT,
            error_code TEXT,
            error_message TEXT,
            FOREIGN KEY(last_seen_scan_id) REFERENCES scans(id)
        );

        CREATE INDEX IF NOT EXISTS idx_files_content
        ON files(size, content_hash)
        WHERE hash_status = 'complete';

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_root_relative TEXT NOT NULL,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL,
            filter_snapshot TEXT NOT NULL,
            files_seen INTEGER NOT NULL DEFAULT 0,
            cache_hits INTEGER NOT NULL DEFAULT 0,
            files_hashed INTEGER NOT NULL DEFAULT 0,
            errors INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS scan_scopes (
            scope_path TEXT PRIMARY KEY,
            last_complete_scan_id INTEGER NOT NULL,
            last_completed_at TEXT NOT NULL,
            filter_fingerprint TEXT NOT NULL,
            FOREIGN KEY(last_complete_scan_id) REFERENCES scans(id)
        );
        """
    )


def init_cache(root: Path, include_extensions: tuple[str, ...]) -> CacheLocation:
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    location = cache_location(root)
    location.db_path.parent.mkdir(exist_ok=True)
    location.lock_path.touch(exist_ok=True)
    with open_cache(location) as connection:
        create_schema(connection)
        set_meta(connection, "schema_version", SCHEMA_VERSION)
        set_meta(connection, "cache_id", get_meta(connection, "cache_id") or str(uuid.uuid4()))
        set_meta(connection, "hash_algorithm", HASH_ALGORITHM)
        set_meta(connection, "include_extensions", serialize_extensions(include_extensions))
        set_meta(connection, "created_at", get_meta(connection, "created_at") or utc_now())
    return location


def set_meta(connection: sqlite3.Connection, key: str, value: str) -> None:
    connection.execute(
        """
        INSERT INTO cache_meta(key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (key, value),
    )


def get_meta(connection: sqlite3.Connection, key: str) -> str | None:
    row = connection.execute("SELECT value FROM cache_meta WHERE key = ?", (key,)).fetchone()
    return None if row is None else str(row["value"])


def get_include_extensions(connection: sqlite3.Connection) -> tuple[str, ...]:
    return deserialize_extensions(get_meta(connection, "include_extensions"))


def validate_cache(location: CacheLocation) -> bool:
    if not location.db_path.is_file():
        return False
    try:
        with open_cache(location) as connection:
            schema_version = get_meta(connection, "schema_version")
            hash_algorithm = get_meta(connection, "hash_algorithm")
            required = {"cache_meta", "files", "scans", "scan_scopes"}
            rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
            tables = {str(row["name"]) for row in rows}
            return schema_version == SCHEMA_VERSION and hash_algorithm == HASH_ALGORITHM and required <= tables
    except CacheError:
        return False
    except sqlite3.Error:
        return False


def begin_scan(connection: sqlite3.Connection, scan_root_relative: str, include_extensions: tuple[str, ...]) -> int:
    cursor = connection.execute(
        """
        INSERT INTO scans(scan_root_relative, started_at, status, filter_snapshot)
        VALUES (?, ?, 'running', ?)
        """,
        (
            scan_root_relative,
            utc_now(),
            json.dumps({"include_extensions": include_extensions}, sort_keys=True),
        ),
    )
    connection.commit()
    return int(cursor.lastrowid)


def finish_scan(
    connection: sqlite3.Connection,
    scan_id: int,
    *,
    status: str,
    files_seen: int,
    cache_hits: int,
    files_hashed: int,
    errors: int,
) -> None:
    connection.execute(
        """
        UPDATE scans
        SET finished_at = ?, status = ?, files_seen = ?, cache_hits = ?, files_hashed = ?, errors = ?
        WHERE id = ?
        """,
        (utc_now(), status, files_seen, cache_hits, files_hashed, errors, scan_id),
    )
    connection.commit()


def complete_scope(
    connection: sqlite3.Connection,
    scope_path: str,
    scan_id: int,
    include_extensions: tuple[str, ...],
) -> None:
    fingerprint = json.dumps({"include_extensions": include_extensions}, sort_keys=True)
    connection.execute(
        """
        INSERT INTO scan_scopes(scope_path, last_complete_scan_id, last_completed_at, filter_fingerprint)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(scope_path) DO UPDATE SET
            last_complete_scan_id = excluded.last_complete_scan_id,
            last_completed_at = excluded.last_completed_at,
            filter_fingerprint = excluded.filter_fingerprint
        """,
        (scope_path, scan_id, utc_now(), fingerprint),
    )
    connection.commit()


def relative_to_cache(root: Path, path: Path) -> str:
    rel = path.resolve().relative_to(root.resolve())
    return "" if str(rel) == "." else rel.as_posix()


def has_complete_scope(connection: sqlite3.Connection, requested_relative: str) -> bool:
    requested = requested_relative.strip("/")
    rows = connection.execute("SELECT scope_path FROM scan_scopes").fetchall()
    for row in rows:
        scope = str(row["scope_path"]).strip("/")
        if scope == "":
            return True
        if requested == scope or requested.startswith(f"{scope}/"):
            return True
    return False
