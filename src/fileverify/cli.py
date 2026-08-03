from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer

from . import cache
from .comparer import compare_contains
from .discovery import resolve_cache_for_path
from .errors import (
    EXIT_DIFFERENT,
    EXIT_MULTIPLE_CACHES,
    EXIT_OK,
    EXIT_SCAN_ERROR,
    EXIT_USAGE,
    CacheNotFoundError,
    MultipleCachesFoundError,
)
from .filters import normalize_extensions
from .models import ScanFileEvent
from .scanner import scan_path

app = typer.Typer(help="Verify file contents using cached BLAKE3 hashes.")
cache_app = typer.Typer(help="Manage fileverify caches.")
app.add_typer(cache_app, name="cache")


@cache_app.command("init")
def cache_init(
    cache_root: Path = typer.Argument(..., help="Root directory that will contain .fileverify."),
    include_ext: str = typer.Option(
        "mp4,mov,jpg,jpeg,dng,lrf,srt,thm,wav",
        "--include-ext",
        help="Comma-separated extension whitelist.",
    ),
) -> None:
    extensions = normalize_extensions(include_ext)
    location = cache.init_cache(cache_root, extensions)
    typer.echo(f"Initialized cache: {location.db_path}")
    typer.echo(f"Included extensions: {','.join(extensions)}")


@app.command("scan")
def scan(
    path: Path = typer.Argument(..., help="Directory to scan."),
    cache_root: Optional[Path] = typer.Option(None, "--cache-root", help="Explicit cache root."),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Print each included file when scan processing starts.",
    ),
) -> None:
    reporter = VerboseScanReporter() if verbose else None
    try:
        location, warnings = resolve_cache_for_path(path, cache_root)
        for warning in warnings:
            typer.echo(warning, err=True)
        stats = scan_path(path, location, on_file_event=reporter)
        if reporter is not None:
            reporter.finish()
    except MultipleCachesFoundError as exc:
        typer.echo("Multiple valid caches found:", err=True)
        for candidate in exc.candidates:
            typer.echo(f"  {candidate}", err=True)
        raise typer.Exit(EXIT_MULTIPLE_CACHES) from exc
    except (CacheNotFoundError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(EXIT_USAGE) from exc

    typer.echo(f"Cache root: {location.root}")
    typer.echo(f"Files seen: {stats.files_seen}")
    typer.echo(f"Cache hits: {stats.cache_hits}")
    typer.echo(f"Files hashed: {stats.files_hashed}")
    typer.echo(f"Errors: {stats.errors}")
    if stats.interrupted:
        typer.echo("Scan interrupted; completed file hashes remain cached.", err=True)
        raise typer.Exit(EXIT_SCAN_ERROR)


@app.command("compare")
def compare(
    source: Path = typer.Argument(..., help="Source path inside a cache root."),
    target: Path = typer.Argument(..., help="Target path inside a cache root."),
) -> None:
    try:
        source_location, source_warnings = resolve_cache_for_path(source, None)
        target_location, target_warnings = resolve_cache_for_path(target, None)
    except MultipleCachesFoundError as exc:
        typer.echo("Multiple valid caches found:", err=True)
        for candidate in exc.candidates:
            typer.echo(f"  {candidate}", err=True)
        raise typer.Exit(EXIT_MULTIPLE_CACHES) from exc
    except CacheNotFoundError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(EXIT_USAGE) from exc

    for warning in source_warnings + target_warnings:
        typer.echo(warning, err=True)

    result = compare_contains(source.resolve(), target.resolve(), source_location, target_location)
    if result.target_incomplete:
        typer.echo("Warning: one or both compared ranges are not marked as completely scanned.", err=True)
        typer.echo(f"Run: fileverify scan {source}", err=True)
        typer.echo(f"Run: fileverify scan {target}", err=True)

    if result.source_errors:
        typer.echo("Source scan errors:", err=True)
        for path in result.source_errors:
            typer.echo(f"  {path}", err=True)

    if result.duplicate_target_keys:
        typer.echo(f"Target duplicate content groups: {result.duplicate_target_keys}")

    if not result.missing and not result.source_errors and not result.target_incomplete:
        typer.echo("FOUND: all source file contents exist in target")
        raise typer.Exit(EXIT_OK)

    if result.target_incomplete or result.source_errors:
        if result.missing:
            typer.echo("Potential missing content, but scan scope is incomplete:")
            for relative_path, size, digest in result.missing:
                typer.echo(f"  {relative_path} size={size} hash={digest}")
        raise typer.Exit(EXIT_SCAN_ERROR)

    if result.missing:
        typer.echo("MISSING_IN_TARGET:")
        for relative_path, size, digest in result.missing:
            typer.echo(f"  {relative_path} size={size} hash={digest}")
        raise typer.Exit(EXIT_DIFFERENT)

    raise typer.Exit(EXIT_SCAN_ERROR)


def main() -> None:
    app()


class VerboseScanReporter:
    def __init__(self) -> None:
        self._stream = sys.stderr
        self._is_tty = self._stream.isatty()
        self._line_open = False
        self._last_events: dict[str, tuple[str, int | None]] = {}

    def __call__(self, event: ScanFileEvent) -> None:
        key = (event.status, event.percent)
        if self._last_events.get(event.relative_path) == key:
            return
        self._last_events[event.relative_path] = key

        message = f"Processing: {event.relative_path} [{_event_label(event)}]"
        if self._is_tty:
            self._stream.write(f"\r\033[K{message}")
            self._line_open = event.status == "hashing"
            if not self._line_open:
                self._stream.write("\n")
            self._stream.flush()
            return

        typer.echo(message, err=True)

    def finish(self) -> None:
        if self._is_tty and self._line_open:
            self._stream.write("\n")
            self._stream.flush()
            self._line_open = False


def _event_label(event: ScanFileEvent) -> str:
    if event.status == "cache_hit":
        return "cache hit"
    if event.status == "hashing":
        percent = 0 if event.percent is None else event.percent
        return f"hashing {percent}%"
    return event.status
