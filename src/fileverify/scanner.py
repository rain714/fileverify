from __future__ import annotations

from collections.abc import Callable
import os
import sqlite3
from pathlib import Path

from . import cache
from .filters import is_excluded_name, should_include_file
from .hashing import hash_file
from .lock import exclusive_lock
from .models import HASH_ALGORITHM, CacheLocation, ScanFileEvent, ScanStats


def iter_files(root: Path, include_extensions: tuple[str, ...]):
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                sorted_entries = sorted(entries, key=lambda entry: entry.name)
                child_dirs: list[Path] = []
                for entry in sorted_entries:
                    path = Path(entry.path)
                    if is_excluded_name(path):
                        continue
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            child_dirs.append(path)
                            continue
                        if entry.is_file(follow_symlinks=False) and should_include_file(path, include_extensions):
                            yield path
                    except OSError:
                        continue
                stack.extend(reversed(child_dirs))
        except PermissionError:
            continue


def scan_path(
    path: Path,
    location: CacheLocation,
    on_file_start: Callable[[str], None] | None = None,
    on_file_event: Callable[[ScanFileEvent], None] | None = None,
) -> ScanStats:
    path = path.resolve()
    if not path.is_dir():
        raise ValueError(f"scan path must be a directory: {path}")
    if not path.is_relative_to(location.root):
        raise ValueError(f"scan path must be inside cache root: {location.root}")

    with exclusive_lock(location.lock_path):
        with cache.open_cache(location) as connection:
            include_extensions = cache.get_include_extensions(connection)
            scan_root_relative = cache.relative_to_cache(location.root, path)
            scan_id = cache.begin_scan(connection, scan_root_relative, include_extensions)
            files_seen = cache_hits = files_hashed = errors = 0
            interrupted = False

            try:
                for file_path in iter_files(path, include_extensions):
                    files_seen += 1
                    relative_path = cache.relative_to_cache(location.root, file_path)
                    if on_file_start is not None:
                        on_file_start(relative_path)
                    try:
                        stat_before = file_path.stat()
                        existing = connection.execute(
                            """
                            SELECT id FROM files
                            WHERE relative_path = ?
                              AND size = ?
                              AND mtime_ns = ?
                              AND hash_algorithm = ?
                              AND hash_status = 'complete'
                            """,
                            (relative_path, stat_before.st_size, stat_before.st_mtime_ns, HASH_ALGORITHM),
                        ).fetchone()
                        if existing is not None:
                            cache_hits += 1
                            if on_file_event is not None:
                                on_file_event(ScanFileEvent(relative_path, "cache_hit"))
                            connection.execute(
                                "UPDATE files SET last_seen_scan_id = ? WHERE relative_path = ?",
                                (scan_id, relative_path),
                            )
                            connection.commit()
                            continue

                        if on_file_event is not None:
                            on_file_event(ScanFileEvent(relative_path, "hashing", 0))

                        def on_hash_progress(bytes_read: int, total_size: int) -> None:
                            if on_file_event is None:
                                return
                            on_file_event(
                                ScanFileEvent(
                                    relative_path,
                                    "hashing",
                                    _progress_percent(bytes_read, total_size),
                                )
                            )

                        content_hash = hash_file(
                            file_path,
                            on_progress=on_hash_progress if on_file_event is not None else None,
                            total_size=stat_before.st_size,
                        )
                        stat_after = file_path.stat()
                        if stat_before.st_size != stat_after.st_size or stat_before.st_mtime_ns != stat_after.st_mtime_ns:
                            errors += 1
                            if on_file_event is not None:
                                on_file_event(ScanFileEvent(relative_path, "error"))
                            upsert_error(
                                connection,
                                relative_path,
                                stat_after.st_size,
                                stat_after.st_mtime_ns,
                                scan_id,
                                "changed_during_hash",
                                "file changed while hashing",
                            )
                            continue

                        files_hashed += 1
                        if on_file_event is not None:
                            on_file_event(ScanFileEvent(relative_path, "hashed"))
                        upsert_complete(
                            connection,
                            relative_path,
                            stat_after.st_size,
                            stat_after.st_mtime_ns,
                            content_hash,
                            scan_id,
                        )
                    except OSError as exc:
                        errors += 1
                        if on_file_event is not None:
                            on_file_event(ScanFileEvent(relative_path, "error"))
                        upsert_error(
                            connection,
                            relative_path,
                            0,
                            0,
                            scan_id,
                            "read_error",
                            str(exc),
                        )
            except KeyboardInterrupt:
                interrupted = True
            finally:
                status = "interrupted" if interrupted else "complete"
                cache.finish_scan(
                    connection,
                    scan_id,
                    status=status,
                    files_seen=files_seen,
                    cache_hits=cache_hits,
                    files_hashed=files_hashed,
                    errors=errors,
                )
                if not interrupted:
                    cache.complete_scope(connection, scan_root_relative, scan_id, include_extensions)

            return ScanStats(
                files_seen=files_seen,
                cache_hits=cache_hits,
                files_hashed=files_hashed,
                errors=errors,
                interrupted=interrupted,
            )


def _progress_percent(bytes_read: int, total_size: int) -> int:
    if total_size <= 0:
        return 100
    return min(100, max(0, int(bytes_read * 100 / total_size)))


def upsert_complete(
    connection: sqlite3.Connection,
    relative_path: str,
    size: int,
    mtime_ns: int,
    content_hash: bytes,
    scan_id: int,
) -> None:
    connection.execute(
        """
        INSERT INTO files(
            relative_path, size, mtime_ns, content_hash, hash_algorithm, hash_status,
            last_seen_scan_id, hashed_at, error_code, error_message
        )
        VALUES (?, ?, ?, ?, ?, 'complete', ?, ?, NULL, NULL)
        ON CONFLICT(relative_path) DO UPDATE SET
            size = excluded.size,
            mtime_ns = excluded.mtime_ns,
            content_hash = excluded.content_hash,
            hash_algorithm = excluded.hash_algorithm,
            hash_status = excluded.hash_status,
            last_seen_scan_id = excluded.last_seen_scan_id,
            hashed_at = excluded.hashed_at,
            error_code = NULL,
            error_message = NULL
        """,
        (relative_path, size, mtime_ns, content_hash, HASH_ALGORITHM, scan_id, cache.utc_now()),
    )
    connection.commit()


def upsert_error(
    connection: sqlite3.Connection,
    relative_path: str,
    size: int,
    mtime_ns: int,
    scan_id: int,
    error_code: str,
    error_message: str,
) -> None:
    connection.execute(
        """
        INSERT INTO files(
            relative_path, size, mtime_ns, content_hash, hash_algorithm, hash_status,
            last_seen_scan_id, hashed_at, error_code, error_message
        )
        VALUES (?, ?, ?, NULL, ?, 'error', ?, NULL, ?, ?)
        ON CONFLICT(relative_path) DO UPDATE SET
            size = excluded.size,
            mtime_ns = excluded.mtime_ns,
            content_hash = NULL,
            hash_algorithm = excluded.hash_algorithm,
            hash_status = excluded.hash_status,
            last_seen_scan_id = excluded.last_seen_scan_id,
            hashed_at = NULL,
            error_code = excluded.error_code,
            error_message = excluded.error_message
        """,
        (relative_path, size, mtime_ns, HASH_ALGORITHM, scan_id, error_code, error_message),
    )
    connection.commit()
