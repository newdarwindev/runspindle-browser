#!/usr/bin/env python3
"""Run pinned KasmVNC passive conformance in a loopback-only namespace.

Retains every log and receipt on /srv/builds. This is a Browser #93 source
slice, not live gateway, handback, or site-effect qualification.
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
WORKER = ROOT / "browser_testing/kasmvnc_native_probe.py"
PACKAGE_SHA = "f57bba80fe7f0ca95e598c395a6a5292d16e04be1e09949410415492ead62fba"
KASM_SHA = "7d93f67719dfc74c50627730ccc5c1cd4d13bf562532e2d470c3d7ef0e358e44"
BWRAP_SHA = "263a40b4dca7b24d47c05bf2f64d05093dbefa8577c556c9a185040a173bf7b8"


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked(path: Path, expected: str, *, executable: bool = False) -> Path:
    resolved = path.resolve(strict=True)
    if not resolved.is_file() or (executable and not os.access(resolved, os.X_OK)):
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
    package: Path, executable: Path, evidence_root: Path, head: str
) -> dict[str, str]:
    if os.geteuid() == 0:
        raise ValueError("unprivileged native probe required")
    if len(head) != 40 or any(c not in "0123456789abcdef" for c in head):
        raise ValueError("invalid reviewed head")
    if git("rev-parse", "HEAD") != head or git("status", "--porcelain"):
        raise ValueError("reviewed Browser checkout changed")
    package = checked(package, PACKAGE_SHA)
    executable = checked(executable, KASM_SHA, executable=True)
    bwrap = checked(Path("/usr/bin/bwrap"), BWRAP_SHA, executable=True)
    if shutil.disk_usage("/").free < 30 * 1024**3:
        raise ValueError("root headroom below 30 GiB")
    if shutil.disk_usage("/srv/builds").free < 2 * 1024**3:
        raise ValueError("build-volume headroom below 2 GiB")
    if evidence_root.is_symlink() or not evidence_root.is_dir():
        raise ValueError("evidence root unavailable")
    evidence_root = evidence_root.resolve(strict=True)
    if not evidence_root.is_relative_to(Path("/srv/builds")):
        raise ValueError("evidence must stay on build volume")
    run_dir = evidence_root / f"kasm-run-{int(time.time())}-{os.getpid()}"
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
        "/etc/alternatives",
        "/etc/alternatives",
        "--ro-bind",
        str(ROOT),
        "/source",
        "--ro-bind",
        str(executable),
        "/test-deps/Xkasmvnc",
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
                timeout=45,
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
        receipt.get("status") != "native_frame_and_server_input_rejection_passed"
        or receipt.get("source_head") != head
        or receipt.get("kasmvnc_sha256") != KASM_SHA
        or receipt.get("adapter_sha256")
        != digest(ROOT / "browser_runtime/kasmvnc_native.py")
        or receipt.get("probe_sha256") != digest(WORKER)
        or receipt.get("passive_input_events") != 0
        or receipt.get("passive_key_events") != 0
        or not isinstance(receipt.get("positive_control_events"), int)
        or receipt["positive_control_events"] < 1
        or not isinstance(receipt.get("positive_key_events"), int)
        or receipt["positive_key_events"] < 1
        or receipt.get("before") != [1, 1]
        or receipt.get("after_view") != [1, 1]
        or receipt.get("after_full") != [1, 1]
        or receipt.get("after_local_control") != [40, 40]
        or receipt.get("server_exit") != 0
        or receipt.get("stopped_server_binding_denied") is not True
        or receipt.get("unsafe_server_binding_denied") is not True
        or receipt.get("unsafe_server_exit") != 0
        or not isinstance(receipt.get("server_starttime"), str)
        or not receipt["server_starttime"].isdigit()
        or not isinstance(receipt.get("server_listener_inode"), str)
        or not receipt["server_listener_inode"].isdigit()
        or receipt.get("event_observer_stopped") is not True
        or not (run_dir / "xkasmvnc.log").is_file()
        or not (run_dir / "xkasmvnc-missing-pointer-disable.log").is_file()
        or not (run_dir / "xev.log").is_file()
    ):
        raise RuntimeError(f"native receipt disagrees; evidence retained at {run_dir}")
    if git("rev-parse", "HEAD") != head or git("status", "--porcelain"):
        raise RuntimeError(
            f"source changed during native probe; evidence retained at {run_dir}"
        )
    return {
        "status": receipt["status"],
        "source_head": head,
        "package_sha256": digest(package),
        "receipt": str(receipt_path),
        "receipt_sha256": digest(receipt_path),
        "evidence": str(run_dir),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--xkasmvnc", required=True, type=Path)
    parser.add_argument("--evidence-root", required=True, type=Path)
    parser.add_argument("--expected-head", required=True)
    args = parser.parse_args()
    try:
        result = run(
            args.package, args.xkasmvnc, args.evidence_root, args.expected_head
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "blocked", "reason": str(error)}))
        return 78
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
