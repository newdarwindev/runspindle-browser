#!/usr/bin/env python3
"""Run the pinned PinchTab transport probe in a loopback-only namespace.

This is a Browser #93 source/transport slice, not full gateway qualification.
It retains every probe log and receipt in the selected data-volume directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "browser_testing/pinchtab_native_probe.py"
PINCHTAB_SHA = "9e11d16cb43c9ee52dd496529f96f745ab585fb43d8962aa54af2c938fbfd842"
CHROMIUM_SHA = "32a85cb0cf284adc64c04c4059a9416750b0143488f3d623f0efad81a4aee9e1"
CERTUTIL_SHA = "315719d1cf04b4fbfcf22cc59a75c1acf88810a34acb9534efe1ac2d7177507f"
BWRAP_SHA = "263a40b4dca7b24d47c05bf2f64d05093dbefa8577c556c9a185040a173bf7b8"


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked(path: Path, expected: str) -> Path:
    resolved = path.resolve(strict=True)
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise ValueError("native dependency unavailable")
    if digest(resolved) != expected:
        raise ValueError("native dependency pin mismatch")
    return resolved


def git(*args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(ROOT), *args],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return result.stdout.strip()


def run(
    pinchtab: Path, certutil: Path, evidence_root: Path, head: str
) -> dict[str, str]:
    if os.geteuid() == 0:
        raise ValueError("unprivileged native probe required")
    if git("rev-parse", "HEAD") != head or git("status", "--porcelain"):
        raise ValueError("reviewed Browser checkout changed")
    if len(head) != 40 or any(c not in "0123456789abcdef" for c in head):
        raise ValueError("invalid reviewed head")
    pinchtab = checked(pinchtab, PINCHTAB_SHA)
    certutil = checked(certutil, CERTUTIL_SHA)
    checked(Path("/usr/lib/chromium/chromium"), CHROMIUM_SHA)
    bwrap = checked(Path("/usr/bin/bwrap"), BWRAP_SHA)
    if shutil.disk_usage("/").free < 30 * 1024**3:
        raise ValueError("root headroom below 30 GiB")
    if shutil.disk_usage("/srv/builds").free < 2 * 1024**3:
        raise ValueError("build-volume headroom below 2 GiB")
    if evidence_root.is_symlink() or not evidence_root.is_dir():
        raise ValueError("evidence root unavailable")
    evidence_root = evidence_root.resolve(strict=True)
    if not evidence_root.is_relative_to(Path("/srv/builds")):
        raise ValueError("evidence must stay on build volume")
    run_dir = evidence_root / f"run-{int(time.time())}-{os.getpid()}"
    run_dir.mkdir(mode=0o700)

    command = [
        str(bwrap),
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--tmpfs",
        "/",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--ro-bind",
        "/etc/fonts",
        "/etc/fonts",
        "--ro-bind",
        str(ROOT),
        "/source",
        "--ro-bind",
        str(pinchtab),
        "/test-deps/pinchtab",
        "--ro-bind",
        str(certutil),
        "/test-deps/certutil",
        "--ro-bind",
        str(WORKER),
        "/probe.py",
        "--bind",
        str(run_dir),
        "/evidence",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "REVIEWED_HEAD",
        head,
        "--",
        "/usr/bin/python3",
        "-B",
        "/probe.py",
    ]
    descriptor = os.open(
        run_dir / "wrapper.log", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
    )
    with os.fdopen(descriptor, "wb") as log:
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=90,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"native probe timed out; evidence retained at {run_dir}"
            ) from None
    if completed.returncode != 0:
        raise RuntimeError(f"native probe failed; evidence retained at {run_dir}")
    receipt_path = run_dir / "receipt.json"
    receipt = json.loads(receipt_path.read_text())
    if (
        receipt.get("schema") != "runspindle.browser.pinchtab-native-probe.v2"
        or receipt.get("status") != "transport_readback_restart_fence_passed"
        or receipt.get("source_head") != head
        or receipt.get("pinchtab_sha256") != PINCHTAB_SHA
        or receipt.get("chromium_sha256") != CHROMIUM_SHA
        or receipt.get("certutil_sha256") != CERTUTIL_SHA
        or receipt.get("bwrap_sha256") != BWRAP_SHA
        or receipt.get("adapter_sha256")
        != digest(ROOT / "browser_runtime/pinchtab_native.py")
        or receipt.get("probe_sha256") != digest(WORKER)
        or receipt.get("submission_count") != 1
        or receipt.get("action_count") != 1
        or receipt.get("after_url") != receipt.get("origin", "") + "/confirmation"
        or receipt.get("server_exit") != 0
        or receipt.get("restarted_server_exit") != 0
        or receipt.get("stale_input_denied") is not True
        or receipt.get("stale_wire_requests") != 0
        or receipt.get("transport_restart_denied_without_connect") is not True
        or not str(receipt.get("server_listener_inode", "")).isdigit()
        or not str(receipt.get("server_starttime", "")).isdigit()
        or receipt.get("expired_input_denied") is not True
        or receipt.get("expired_wire_requests") != 0
        or not isinstance(receipt.get("first_process_generation"), str)
        or not isinstance(receipt.get("restarted_process_generation"), str)
        or receipt["first_process_generation"]
        == receipt["restarted_process_generation"]
        or receipt.get("site_thread_stopped") is not True
        or not (run_dir / "pinchtab-server.log").is_file()
        or not (run_dir / "pinchtab-restart-server.log").is_file()
        or not (run_dir / "synthetic-lease/leases.sqlite").is_file()
    ):
        raise RuntimeError(f"native receipt disagrees; evidence retained at {run_dir}")
    if git("rev-parse", "HEAD") != head or git("status", "--porcelain"):
        raise RuntimeError(
            f"source changed during native probe; evidence retained at {run_dir}"
        )
    return {
        "status": "transport_readback_restart_fence_passed",
        "source_head": head,
        "receipt": str(receipt_path),
        "receipt_sha256": digest(receipt_path),
        "evidence": str(run_dir),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pinchtab", required=True, type=Path)
    parser.add_argument("--certutil", required=True, type=Path)
    parser.add_argument("--evidence-root", required=True, type=Path)
    parser.add_argument("--expected-head", required=True)
    args = parser.parse_args()
    try:
        result = run(
            args.pinchtab, args.certutil, args.evidence_root, args.expected_head
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "blocked", "reason": str(error)}))
        return 78
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
