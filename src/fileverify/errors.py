from __future__ import annotations


EXIT_OK = 0
EXIT_DIFFERENT = 1
EXIT_SCAN_ERROR = 2
EXIT_USAGE = 3
EXIT_DB_ERROR = 4
EXIT_MULTIPLE_CACHES = 5


class FileVerifyError(Exception):
    exit_code = EXIT_USAGE


class CacheError(FileVerifyError):
    exit_code = EXIT_DB_ERROR


class CacheNotFoundError(FileVerifyError):
    exit_code = EXIT_USAGE


class MultipleCachesFoundError(FileVerifyError):
    exit_code = EXIT_MULTIPLE_CACHES

    def __init__(self, candidates: list[str]) -> None:
        self.candidates = candidates
        super().__init__("multiple valid caches found")


class ScanError(FileVerifyError):
    exit_code = EXIT_SCAN_ERROR
