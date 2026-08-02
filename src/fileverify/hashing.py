from __future__ import annotations

from pathlib import Path

from blake3 import blake3

CHUNK_SIZE = 8 * 1024 * 1024


def hash_file(path: Path) -> bytes:
    hasher = blake3()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            hasher.update(chunk)
    return hasher.digest(length=32)
