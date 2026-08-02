from __future__ import annotations

from pathlib import Path

from .cache import cache_location, validate_cache
from .errors import CacheNotFoundError, MultipleCachesFoundError
from .models import CacheDiscoveryResult, CacheLocation


def discover_caches(path: Path) -> CacheDiscoveryResult:
    current = path.resolve()
    if current.is_file():
        current = current.parent
    warnings: list[str] = []
    candidates: list[CacheLocation] = []

    while True:
        try:
            location = cache_location(current)
            if validate_cache(location):
                candidates.append(location)
        except PermissionError as exc:
            warnings.append(f"warning: cannot inspect {current}: {exc}")

        if current.parent == current:
            break
        current = current.parent

    return CacheDiscoveryResult(candidates=candidates, warnings=warnings)


def resolve_cache_for_path(path: Path, cache_root: Path | None = None) -> tuple[CacheLocation, list[str]]:
    if cache_root is not None:
        location = cache_location(cache_root)
        if not validate_cache(location):
            raise CacheNotFoundError(f"no valid cache at {location.db_path}")
        return location, []

    result = discover_caches(path)
    if not result.candidates:
        raise CacheNotFoundError(f"no valid cache found for {path}")
    if len(result.candidates) > 1:
        raise MultipleCachesFoundError([str(candidate.root) for candidate in result.candidates])
    return result.candidates[0], result.warnings
