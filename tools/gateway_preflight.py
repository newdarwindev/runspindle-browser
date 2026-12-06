"""Verify authorized gateway artifact pins without launching any dependency."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

ROLES = (
    "openbao",
    "chromium",
    "pinchtab",
    "kasmvnc",
    "pinchtab_adapter",
    "kasmvnc_adapter",
)
EXECUTABLES = frozenset(ROLES[:4])
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_ARTIFACT = 1024 * 1024 * 1024
MAX_CONFIG = 16384


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _load(path: Path) -> dict[str, str]:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("config must be a regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("config must be a regular file")
        raw = source.read(MAX_CONFIG + 1)
    if len(raw) > MAX_CONFIG:
        raise ValueError("oversized config")
    result = json.loads(raw, object_pairs_hook=_pairs)
    if (
        type(result) is not dict
        or set(result) != set(ROLES)
        or any(type(value) is not str or not value for value in result.values())
    ):
        raise ValueError("invalid role map")
    return {role: result[role] for role in ROLES}


def _identity(record: os.stat_result) -> tuple[int, ...]:
    return (
        record.st_dev,
        record.st_ino,
        record.st_mode,
        record.st_size,
        record.st_mtime_ns,
        record.st_ctime_ns,
    )


def _verify(
    path: Path, *, pin: str, executable: bool, seen: set[tuple[int, ...]]
) -> str:
    if not path.is_absolute():
        return "not_absolute"
    try:
        observed = path.lstat()
        if not stat.S_ISREG(observed.st_mode):
            return "not_regular"
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            start = os.fstat(source.fileno())
            if _identity(start) != _identity(observed):
                return "changed_during_read"
            if not 0 < start.st_size <= MAX_ARTIFACT:
                return "invalid_size"
            if executable and start.st_mode & 0o111 == 0:
                return "not_executable"
            key = _identity(start)[:2]
            if key in seen:
                return "duplicate_artifact"
            seen.add(key)
            digest = hashlib.sha256()
            remaining = start.st_size
            while remaining:
                chunk = source.read(min(remaining, 1024 * 1024))
                if not chunk:
                    return "changed_during_read"
                remaining -= len(chunk)
                digest.update(chunk)
            if (
                source.read(1)
                or _identity(os.fstat(source.fileno())) != _identity(start)
                or _identity(path.lstat()) != _identity(start)
            ):
                return "changed_during_read"
            return "match" if digest.hexdigest() == pin else "digest_mismatch"
    except OSError:
        return "unavailable"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reviewed-pins", type=Path, required=True)
    parser.add_argument("--candidate-paths", type=Path, required=True)
    args = parser.parse_args()
    report: dict[str, object] = {
        "evidence_class": "local_artifact_bytes_only",
        "product_acceptance": "not_run",
        "gateway_status": "blocked",
    }
    try:
        pins = _load(args.reviewed_pins)
        if (
            any(SHA256.fullmatch(pin) is None for pin in pins.values())
            or len(set(pins.values())) != len(ROLES)
        ):
            raise ValueError("invalid reviewed pins")
        candidates = _load(args.candidate_paths)
    except (OSError, UnicodeError, ValueError, RecursionError):
        report["artifact_check"] = "invalid_or_missing_configuration"
        print(json.dumps(report, sort_keys=True))
        return 2
    seen: set[tuple[int, ...]] = set()
    results = {
        role: _verify(
            Path(candidates[role]),
            pin=pins[role],
            executable=role in EXECUTABLES,
            seen=seen,
        )
        for role in ROLES
    }
    matched = all(status == "match" for status in results.values())
    report["artifact_check"] = "pins_match" if matched else "blocked"
    report["roles"] = results
    print(json.dumps(report, sort_keys=True))
    return 0 if matched else 2


if __name__ == "__main__":
    raise SystemExit(main())
