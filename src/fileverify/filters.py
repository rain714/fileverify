from __future__ import annotations

import fnmatch
from pathlib import Path

from .models import DEFAULT_INCLUDE_EXTENSIONS

EXCLUDED_NAMES = {
    ".DS_Store",
    ".Spotlight-V100",
    ".Trashes",
    ".fseventsd",
    ".fileverify",
}
EXCLUDED_PATTERNS = ("._*",)


def normalize_extensions(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return DEFAULT_INCLUDE_EXTENSIONS
    normalized: list[str] = []
    for item in raw.split(","):
        ext = item.strip().lower()
        if not ext:
            continue
        if ext.startswith("."):
            ext = ext[1:]
        if ext and ext not in normalized:
            normalized.append(ext)
    return tuple(normalized)


def serialize_extensions(extensions: tuple[str, ...]) -> str:
    return ",".join(extensions)


def deserialize_extensions(value: str | None) -> tuple[str, ...]:
    return normalize_extensions(value)


def is_excluded_name(path: Path) -> bool:
    name = path.name
    if name in EXCLUDED_NAMES:
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in EXCLUDED_PATTERNS)


def should_include_file(path: Path, include_extensions: tuple[str, ...]) -> bool:
    if is_excluded_name(path):
        return False
    suffix = path.suffix.lower()
    if not suffix:
        return False
    return suffix[1:] in include_extensions
