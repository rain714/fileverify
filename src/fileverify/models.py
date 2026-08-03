from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal


SCHEMA_VERSION = "1"
HASH_ALGORITHM = "blake3-256"
DEFAULT_INCLUDE_EXTENSIONS = ("mp4", "mov", "jpg", "jpeg", "dng", "lrf", "srt", "thm")


@dataclass(frozen=True)
class CacheLocation:
    root: Path
    db_path: Path
    lock_path: Path


@dataclass(frozen=True)
class CacheDiscoveryResult:
    candidates: list[CacheLocation]
    warnings: list[str]


@dataclass(frozen=True)
class ScanStats:
    files_seen: int = 0
    cache_hits: int = 0
    files_hashed: int = 0
    errors: int = 0
    interrupted: bool = False


@dataclass(frozen=True)
class ScanFileEvent:
    relative_path: str
    status: Literal["hashing", "cache_hit", "hashed", "error"]
    percent: int | None = None


@dataclass(frozen=True)
class CompareResult:
    missing: list[tuple[str, int, str]]
    source_errors: list[str]
    target_incomplete: bool
    duplicate_target_keys: int
