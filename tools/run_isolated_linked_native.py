#!/usr/bin/env python3
"""Qualify a headed PinchTab on one passive KasmVNC display, locally only.

Retain every probe log and receipt on /srv/builds. This uses synthetic
authority and does not qualify production handback or CI admission.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "browser_testing/linked_native_probe.py"
PINCH_SHA = "9e11d16cb43c9ee52dd496529f96f745ab585fb43d8962aa54af2c938fbfd842"
PACKAGE_SHA = "f57bba80fe7f0ca95e598c395a6a5292d16e04be1e09949410415492ead62fba"
KASM_SHA = "7d93f67719dfc74c50627730ccc5c1cd4d13bf562532e2d470c3d7ef0e358e44"
CERTUTIL_SHA = "315719d1cf04b4fbfcf22cc59a75c1acf88810a34acb9534efe1ac2d7177507f"
CHROMIUM_SHA = "32a85cb0cf284adc64c04c4059a9416750b0143488f3d623f0efad81a4aee9e1"
BWRAP_SHA = "263a40b4dca7b24d47c05bf2f64d05093dbefa8577c556c9a185040a173bf7b8"


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked(path: Path, expected: str, *, executable: bool = True) -> Path:
    result = path.resolve(strict=True)
    if not result.is_file() or (executable and not os.access(result, os.X_OK)):
        raise ValueError("native dependency unavailable")
    if digest(result) != expected:
        raise ValueError("native dependency pin mismatch")
    return result


def git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout.strip()


def run(
    pinchtab: Path,
    package: Path,
    xkasmvnc: Path,
    certutil: Path,
    evidence_root: Path,
    head: str,
) -> dict[str, str]:
    if os.geteuid() == 0:
        raise ValueError("unprivileged probe required")
    if (
        len(head) != 40
        or any(c not in "0123456789abcdef" for c in head)
        or git("rev-parse", "HEAD") != head
        or git("status", "--porcelain")
    ):
        raise ValueError("reviewed Browser checkout changed")
    pinchtab = checked(pinchtab, PINCH_SHA)
    package = checked(package, PACKAGE_SHA, executable=False)
    xkasmvnc = checked(xkasmvnc, KASM_SHA)
    certutil = checked(certutil, CERTUTIL_SHA)
    bwrap = checked(Path("/usr/bin/bwrap"), BWRAP_SHA)
    checked(Path("/usr/lib/chromium/chromium"), CHROMIUM_SHA)
    if shutil.disk_usage("/").free < 30 * 1024**3:
        raise ValueError("root headroom below 30 GiB")
    if shutil.disk_usage("/srv/builds").free < 2 * 1024**3:
        raise ValueError("build-volume headroom below 2 GiB")
    if evidence_root.is_symlink() or not evidence_root.is_dir():
        raise ValueError("evidence root unavailable")
    evidence_root = evidence_root.resolve(strict=True)
    if not evidence_root.is_relative_to(Path("/srv/builds")):
        raise ValueError("evidence must stay on build volume")
    run_dir = evidence_root / f"linked-run-{int(time.time())}-{os.getpid()}"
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
        str(pinchtab),
        "/test-deps/pinchtab",
        "--ro-bind",
        str(xkasmvnc),
        "/test-deps/Xkasmvnc",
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
                timeout=120,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"linked probe timed out; evidence retained at {run_dir}"
            ) from None
    if completed.returncode != 0:
        raise RuntimeError(f"linked probe failed; evidence retained at {run_dir}")
    receipt_path = run_dir / "result.json"
    receipt = json.loads(receipt_path.read_text())
    if (
        receipt.get("schema") != "runspindle.browser.linked-native-probe.v3"
        or receipt.get("status") != "linked_headed_submission_passed"
        or receipt.get("source_head") != head
        or receipt.get("pinchtab_sha256") != PINCH_SHA
        or receipt.get("kasmvnc_sha256") != KASM_SHA
        or receipt.get("chromium_sha256") != CHROMIUM_SHA
        or receipt.get("certutil_sha256") != CERTUTIL_SHA
        or receipt.get("pinchtab_adapter_sha256")
        != digest(ROOT / "browser_runtime/pinchtab_native.py")
        or receipt.get("kasmvnc_adapter_sha256")
        != digest(ROOT / "browser_runtime/kasmvnc_native.py")
        or receipt.get("probe_sha256") != digest(WORKER)
        or not isinstance(receipt.get("tab_id"), str)
        or not receipt.get("tab_id")
        or receipt.get("focused_tab_id") != receipt.get("tab_id")
        or receipt.get("focused_tab_url") != receipt.get("origin", "") + "/"
        or not isinstance(receipt.get("focused_fixture_frame_sha256"), str)
        or len(receipt["focused_fixture_frame_sha256"]) != 64
        or any(
            c not in "0123456789abcdef" for c in receipt["focused_fixture_frame_sha256"]
        )
        or receipt.get("instance_mode") != "headed"
        or receipt.get("instance_headless") is not False
        or not str(receipt.get("observed_window_id", "")).isdigit()
        or not isinstance(receipt.get("headed_chromium_count"), int)
        or receipt["headed_chromium_count"] < 1
        or receipt.get("frame_changed") is not True
        or receipt.get("action_frame_changed") is not True
        or receipt.get("ledger") != "1"
        or receipt.get("submissions") != 1
        or receipt.get("after_url") != receipt.get("origin", "") + "/confirmation"
        or receipt.get("action_posts") != 1
        or receipt.get("passive_pointer") != [[1, 1], [1, 1], [1, 1]]
        or receipt.get("passive_input_events") != 0
        or receipt.get("passive_key_events") != 0
        or receipt.get("passive_page_input_events") != 0
        or receipt.get("passive_page_phase_barrier") is not True
        or type(receipt.get("positive_control_events")) is not int
        or receipt["positive_control_events"] < 1
        or type(receipt.get("positive_control_key_events")) is not int
        or receipt["positive_control_key_events"] < 1
        or receipt.get("local_pointer_after") != [700, 500]
        or receipt.get("expired_input_denied") is not True
        or receipt.get("expired_wire_requests") != 0
        or receipt.get("synthetic_handback_timeout_denied") is not True
        or receipt.get("synthetic_handback_phase_after_reopen") != "pending"
        or receipt.get("pending_passive_view") != "admitted"
        or not isinstance(receipt.get("pending_passive_frame_sha256"), str)
        or len(receipt["pending_passive_frame_sha256"]) != 64
        or any(
            c not in "0123456789abcdef" for c in receipt["pending_passive_frame_sha256"]
        )
        or receipt.get("synthetic_handback_phase_after_restart") != "pending"
        or receipt.get("synthetic_handback_input_denials") != [True, True]
        or receipt.get("synthetic_handback_wire_requests") != 0
        or receipt.get("handback_passive_pointer") != [[700, 500], [700, 500]]
        or receipt.get("transport_restart_denied_without_connect") is not True
        or receipt.get("stale_input_denied") is not True
        or receipt.get("stale_wire_requests") != 0
        or receipt.get("initial_pinchtab_exit") != 0
        or receipt.get("restarted_pinchtab_exit") != 0
        or receipt.get("kasm_exit") != 0
        or receipt.get("watcher_exit") not in (0, -15)
        or receipt.get("site_thread_stopped") is not True
        or receipt.get("post_teardown_processes_absent") is not True
        or receipt.get("post_teardown_listeners_absent") is not True
        or receipt.get("post_teardown_x_socket_absent") is not True
        or receipt.get("cleanup_errors") != []
        or not all(
            str(receipt.get(field, "")).isdigit()
            for field in (
                "kasm_starttime",
                "kasm_listener_inode",
                "pinchtab_starttime",
                "pinchtab_listener_inode",
            )
        )
        or not all(
            (run_dir / name).is_file()
            for name in (
                "pinchtab.log",
                "pinchtab-restart.log",
                "xkasmvnc.log",
                "xev.log",
                "synthetic-lease/leases.sqlite",
            )
        )
    ):
        raise RuntimeError(f"linked receipt disagrees; evidence retained at {run_dir}")
    if git("rev-parse", "HEAD") != head or git("status", "--porcelain"):
        raise RuntimeError(
            f"source changed during linked probe; evidence retained at {run_dir}"
        )
    return {
        "status": receipt["status"],
        "source_head": head,
        "synthetic_handback": "pending_denial_after_timeout_and_restart",
        "receipt": str(receipt_path),
        "receipt_sha256": digest(receipt_path),
        "evidence": str(run_dir),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pinchtab", required=True, type=Path)
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--xkasmvnc", required=True, type=Path)
    parser.add_argument("--certutil", required=True, type=Path)
    parser.add_argument("--evidence-root", required=True, type=Path)
    parser.add_argument("--expected-head", required=True)
    args = parser.parse_args()
    try:
        result = run(
            args.pinchtab,
            args.package,
            args.xkasmvnc,
            args.certutil,
            args.evidence_root,
            args.expected_head,
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "blocked", "reason": str(error)}))
        return 78
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
