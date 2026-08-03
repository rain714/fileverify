from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from blake3 import blake3

CHUNK_SIZE = 8 * 1024 * 1024


def hash_file(
    path: Path,
    on_progress: Callable[[int, int], None] | None = None,
    total_size: int | None = None,
) -> bytes:
    hasher = blake3()
    bytes_read = 0
    if total_size is None:
        total_size = path.stat().st_size
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            bytes_read += len(chunk)
            hasher.update(chunk)
            if on_progress is not None:
                on_progress(bytes_read, total_size)
    return hasher.digest(length=32)
