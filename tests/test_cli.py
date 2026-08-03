from __future__ import annotations

import sqlite3
from pathlib import Path

from typer.testing import CliRunner

from fileverify import cache
from fileverify.cli import app
from fileverify.filters import normalize_extensions

runner = CliRunner()


def write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def test_cache_init_creates_db_without_scanning(tmp_path: Path) -> None:
    root = tmp_path / "sd"
    result = runner.invoke(app, ["cache", "init", str(root), "--include-ext", ".MP4,JPG,jpg"])

    assert result.exit_code == 0
    db_path = root / ".fileverify" / "cache.sqlite3"
    assert db_path.exists()
    assert (root / ".fileverify" / "lock").exists()

    with sqlite3.connect(db_path) as connection:
        count = connection.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        include_ext = connection.execute(
            "SELECT value FROM cache_meta WHERE key = 'include_extensions'"
        ).fetchone()[0]

    assert count == 0
    assert include_ext == "mp4,jpg"


def test_scan_hashes_included_files_and_reuses_cache(tmp_path: Path) -> None:
    root = tmp_path / "sd"
    write_file(root / "DCIM" / "DJI_001" / "a.MP4", b"video")
    write_file(root / "DCIM" / "DJI_001" / "ignored.txt", b"text")
    write_file(root / ".DS_Store", b"noise")

    runner.invoke(app, ["cache", "init", str(root)])
    first = runner.invoke(app, ["scan", str(root / "DCIM" / "DJI_001")])
    second = runner.invoke(app, ["scan", str(root / "DCIM" / "DJI_001")])

    assert first.exit_code == 0
    assert "Files hashed: 1" in first.output
    assert second.exit_code == 0
    assert "Cache hits: 1" in second.output

    with cache.open_cache(cache.cache_location(root)) as connection:
        rows = connection.execute("SELECT relative_path, hash_status FROM files").fetchall()
        scopes = connection.execute("SELECT scope_path FROM scan_scopes").fetchall()

    assert [(row["relative_path"], row["hash_status"]) for row in rows] == [
        ("DCIM/DJI_001/a.MP4", "complete")
    ]
    assert [row["scope_path"] for row in scopes] == ["DCIM/DJI_001"]


def test_scan_verbose_prints_started_included_files_only(tmp_path: Path) -> None:
    root = tmp_path / "sd"
    included = root / "DCIM" / "DJI_001" / "a.MP4"
    ignored = root / "DCIM" / "DJI_001" / "ignored.txt"
    excluded = root / ".DS_Store"
    write_file(included, b"video")
    write_file(ignored, b"text")
    write_file(excluded, b"noise")
    (root / "DCIM" / "DJI_001" / "linked.MP4").symlink_to(included)
    write_file(root / ".fileverify" / "manual.MP4", b"excluded")

    runner.invoke(app, ["cache", "init", str(root)])
    verbose = runner.invoke(app, ["scan", "-v", str(root / "DCIM" / "DJI_001")])
    plain = runner.invoke(app, ["scan", str(root / "DCIM" / "DJI_001")])
    cached = runner.invoke(app, ["scan", "-v", str(root / "DCIM" / "DJI_001")])

    assert verbose.exit_code == 0
    assert "Processing: DCIM/DJI_001/a.MP4 [hashing 0%]" in verbose.output
    assert "Processing: DCIM/DJI_001/a.MP4 [hashing 100%]" in verbose.output
    assert "Processing: DCIM/DJI_001/a.MP4 [hashed]" in verbose.output
    assert str(included) not in verbose.output
    assert "ignored.txt" not in verbose.output
    assert ".DS_Store" not in verbose.output
    assert "linked.MP4" not in verbose.output
    assert "manual.MP4" not in verbose.output
    assert plain.exit_code == 0
    assert "Processing:" not in plain.output
    assert cached.exit_code == 0
    assert "Processing: DCIM/DJI_001/a.MP4 [cache hit]" in cached.output
    assert "[hashing" not in cached.output


def test_scan_verbose_processes_files_in_name_order(tmp_path: Path) -> None:
    root = tmp_path / "sd"
    scan_dir = root / "DCIM" / "DJI_001"
    write_file(scan_dir / "DJI_20250216211727_0010_D.MP4", b"10")
    write_file(scan_dir / "DJI_20250216195645_0003_D.MP4", b"03")
    write_file(scan_dir / "DJI_20250216195609_0002_D.MP4", b"02")
    write_file(scan_dir / "DJI_20250216181722_0001_D.MP4", b"01")

    runner.invoke(app, ["cache", "init", str(root)])
    result = runner.invoke(app, ["scan", "-v", str(scan_dir)])

    assert result.exit_code == 0
    processing_lines = [line for line in result.output.splitlines() if line.startswith("Processing:")]
    seen_paths: list[str] = []
    for line in processing_lines:
        relative_path = line.removeprefix("Processing: ").rsplit(" [", maxsplit=1)[0]
        if not seen_paths or seen_paths[-1] != relative_path:
            seen_paths.append(relative_path)

    assert seen_paths == [
        "DCIM/DJI_001/DJI_20250216181722_0001_D.MP4",
        "DCIM/DJI_001/DJI_20250216195609_0002_D.MP4",
        "DCIM/DJI_001/DJI_20250216195645_0003_D.MP4",
        "DCIM/DJI_001/DJI_20250216211727_0010_D.MP4",
    ]


def test_discovery_reports_multiple_caches(tmp_path: Path) -> None:
    root = tmp_path / "sd"
    nested = root / "DCIM"
    runner.invoke(app, ["cache", "init", str(root)])
    runner.invoke(app, ["cache", "init", str(nested)])

    result = runner.invoke(app, ["scan", str(nested)])

    assert result.exit_code == 5
    assert "Multiple valid caches found" in result.output


def test_compare_contains_success_and_missing(tmp_path: Path) -> None:
    source = tmp_path / "source"
    target = tmp_path / "target"
    write_file(source / "A" / "clip.mp4", b"same")
    write_file(target / "Other" / "renamed.mov", b"same")

    runner.invoke(app, ["cache", "init", str(source)])
    runner.invoke(app, ["cache", "init", str(target)])
    runner.invoke(app, ["scan", str(source)])
    runner.invoke(app, ["scan", str(target)])

    success = runner.invoke(app, ["compare", str(source), str(target)])
    assert success.exit_code == 0
    assert "FOUND" in success.output

    write_file(source / "A" / "missing.mp4", b"missing")
    runner.invoke(app, ["scan", str(source)])
    missing = runner.invoke(app, ["compare", str(source), str(target)])

    assert missing.exit_code == 1
    assert "MISSING_IN_TARGET" in missing.output
    assert "A/missing.mp4" in missing.output


def test_compare_warns_for_incomplete_target_scope(tmp_path: Path) -> None:
    source = tmp_path / "source"
    target = tmp_path / "target"
    write_file(source / "clip.mp4", b"same")
    write_file(target / "nested" / "clip.mp4", b"same")

    runner.invoke(app, ["cache", "init", str(source)])
    runner.invoke(app, ["cache", "init", str(target)])
    runner.invoke(app, ["scan", str(source)])
    runner.invoke(app, ["scan", str(target / "nested")])

    result = runner.invoke(app, ["compare", str(source), str(target)])

    assert result.exit_code == 2
    assert "not marked as completely scanned" in result.output


def test_compare_does_not_confirm_missing_when_scope_incomplete(tmp_path: Path) -> None:
    source = tmp_path / "source"
    target = tmp_path / "target"
    write_file(source / "clip.mp4", b"missing")
    write_file(target / "nested" / "other.mp4", b"other")

    runner.invoke(app, ["cache", "init", str(source)])
    runner.invoke(app, ["cache", "init", str(target)])
    runner.invoke(app, ["scan", str(source)])
    runner.invoke(app, ["scan", str(target / "nested")])

    result = runner.invoke(app, ["compare", str(source), str(target)])

    assert result.exit_code == 2
    assert "Potential missing content" in result.output
    assert "MISSING_IN_TARGET" not in result.output


def test_normalize_extensions() -> None:
    assert normalize_extensions(".MP4, mov,,jpg,mp4") == ("mp4", "mov", "jpg")
