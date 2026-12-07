#!/usr/bin/env python3
"""Run every discovered unittest module with bounded parallelism and full accounting."""

from __future__ import annotations

import argparse
import concurrent.futures
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SUMMARY = re.compile(r"(?m)^Ran (\d+) tests? in [0-9.]+s$")
SKIPPED = re.compile(r"(?:^|, )skipped=(\d+)(?:,|$)")


def case_ids(suite: unittest.TestSuite) -> list[str]:
    result: list[str] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            result.extend(case_ids(item))
        else:
            result.append(item.id())
    return result


FAILURE_LIMIT = 12
FAILURE_HEADER = re.compile(
    r"(?m)^(FAIL|ERROR): (test_[a-zA-Z0-9_]{1,75}) "
    r"\((test_[a-zA-Z0-9_]{1,75}\.[a-zA-Z_][a-zA-Z0-9_]{0,79})"
    r"(?:\.\2)?\)(?= |$)"
)


def failure_headers(output: str, expected_ids: set[str]) -> list[str]:
    results: dict[str, str] = {}
    for match in FAILURE_HEADER.finditer(output):
        kind, method, owner = match.groups()
        identity = f"{owner}.{method}"
        if identity in expected_ids:
            results.setdefault(identity, f"{kind}: {method} ({owner}.{method})")
            if len(results) > FAILURE_LIMIT:
                break
    return list(results.values())


def run_module(
    module: str, expected_ids: set[str]
) -> tuple[str, int, int, str, list[str]]:
    expected = len(expected_ids)
    command = [
        sys.executable,
        "-m",
        "unittest",
        "discover",
        "-s",
        "tests",
        "-p",
        f"{module}.py",
        "-v",
    ]
    try:
        process = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=840,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return module, 0, 0, "module timed out", []
    output = process.stdout + process.stderr
    counts = SUMMARY.findall(output)
    trailing = re.findall(r"(?m)^(?:OK|FAILED)(?: \(([^\n]*)\))?$", output)
    if process.returncode or len(counts) != 1 or len(trailing) != 1:
        return (
            module,
            0,
            0,
            "module did not pass",
            failure_headers(output, expected_ids),
        )
    count = int(counts[0])
    if count != expected:
        return module, 0, 0, f"expected {expected} tests, observed {count}", []
    skipped = SKIPPED.search(trailing[0])
    return module, count, int(skipped.group(1)) if skipped else 0, "", []


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    if args.workers < 1 or args.workers > 2:
        parser.error("workers must be between one and two")

    started = time.monotonic()
    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT / "tests"), pattern="test_*.py")
    ids = case_ids(suite)
    modules: dict[str, set[str]] = {}
    for case in ids:
        module = case.split(".", 1)[0]
        if (
            not module.startswith("test_")
            or not (ROOT / "tests" / f"{module}.py").is_file()
        ):
            print("invalid discovered unittest module", file=sys.stderr)
            return 1
        modules.setdefault(module, set()).add(case)
    files = {path.stem for path in (ROOT / "tests").glob("test_*.py")}
    if not ids or len(ids) != len(set(ids)) or set(modules) != files:
        print("incomplete or duplicate test discovery", file=sys.stderr)
        return 1

    results: list[tuple[str, int, int, str, list[str]]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {
            executor.submit(run_module, module, count): module
            for module, count in modules.items()
        }
        for future in concurrent.futures.as_completed(futures):
            module, count, skipped, error, headers = future.result()
            results.append((module, count, skipped, error, headers))
            print(f"{module}: {count}/{len(modules[module])} tests", flush=True)

    failures = sorted(
        (module, error, headers) for module, _, _, error, headers in results if error
    )
    total = sum(count for _, count, _, _, _ in results)
    skipped = sum(count for _, _, count, _, _ in results)
    if failures or total != len(ids):
        for module, error, _ in failures:
            print(f"FAILED_MODULE={module}", file=sys.stderr)
            print(f"{module}: {error}", file=sys.stderr)
        headers = [
            header for _, _, module_headers in failures for header in module_headers
        ]
        for header in headers[:FAILURE_LIMIT]:
            print(header, file=sys.stderr)
        if len(headers) > FAILURE_LIMIT:
            print("additional unittest failure identifiers omitted", file=sys.stderr)
        print(f"FAILED: {total}/{len(ids)} discovered tests completed", file=sys.stderr)
        return 1
    print(f"Ran {total} tests in {time.monotonic() - started:.3f}s")
    print(f"OK (skipped={skipped})" if skipped else "OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
