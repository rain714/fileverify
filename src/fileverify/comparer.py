from __future__ import annotations

from pathlib import Path

from . import cache
from .models import CacheLocation, CompareResult


def compare_contains(
    source_path: Path,
    target_path: Path,
    source_location: CacheLocation,
    target_location: CacheLocation,
) -> CompareResult:
    with cache.open_cache(source_location) as source_connection:
        with cache.open_cache(target_location) as target_connection:
            source_scope = cache.relative_to_cache(source_location.root, source_path)
            target_scope = cache.relative_to_cache(target_location.root, target_path)
            source_complete = cache.has_complete_scope(source_connection, source_scope)
            target_complete = cache.has_complete_scope(target_connection, target_scope)

            source_rows = source_connection.execute(
                """
                SELECT relative_path, size, content_hash, error_code
                FROM files
                WHERE hash_status = 'complete' AND relative_path LIKE ?
                ORDER BY relative_path
                """,
                (like_scope(source_scope),),
            ).fetchall()
            source_errors = [
                str(row["relative_path"])
                for row in source_connection.execute(
                    """
                    SELECT relative_path FROM files
                    WHERE hash_status = 'error' AND relative_path LIKE ?
                    ORDER BY relative_path
                    """,
                    (like_scope(source_scope),),
                ).fetchall()
            ]

            target_rows = target_connection.execute(
                """
                SELECT relative_path, size, content_hash
                FROM files
                WHERE hash_status = 'complete' AND relative_path LIKE ?
                ORDER BY relative_path
                """,
                (like_scope(target_scope),),
            ).fetchall()

            target_keys: dict[tuple[int, bytes], list[str]] = {}
            for row in target_rows:
                key = (int(row["size"]), bytes(row["content_hash"]))
                target_keys.setdefault(key, []).append(str(row["relative_path"]))

            missing: list[tuple[str, int, str]] = []
            seen_source_keys: set[tuple[int, bytes]] = set()
            for row in source_rows:
                key = (int(row["size"]), bytes(row["content_hash"]))
                if key in seen_source_keys:
                    continue
                seen_source_keys.add(key)
                if key not in target_keys:
                    missing.append((str(row["relative_path"]), int(row["size"]), bytes(row["content_hash"]).hex()))

            duplicate_target_keys = sum(1 for paths in target_keys.values() if len(paths) > 1)
            return CompareResult(
                missing=missing,
                source_errors=source_errors,
                target_incomplete=not target_complete or not source_complete,
                duplicate_target_keys=duplicate_target_keys,
            )


def like_scope(scope: str) -> str:
    scope = scope.strip("/")
    if scope == "":
        return "%"
    return f"{scope}/%"
