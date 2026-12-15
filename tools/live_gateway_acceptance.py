#!/usr/bin/env python3
"""Run Browser #93's implemented live synthetic slice, without production access."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from browser_testing.account_e2e import BAO_SHA256, CHROMIUM_PINS  # noqa: E402
from tools import run_isolated_kasmvnc_native as kasm_lane  # noqa: E402
from tools import run_isolated_linked_native as linked_lane  # noqa: E402
from tools import run_isolated_pinchtab_native as pinch_lane  # noqa: E402
from tools.qualify_account_e2e import passed_mode, source_hashes  # noqa: E402
from tools.run_isolated_account_e2e import (  # noqa: E402
    BWRAP_SHA256,
    CERTUTIL_PINS,
    run,
)


def identity(path: Path | None, digests: set[str]) -> str:
    if path is None:
        return "missing"
    try:
        pinned = path.resolve(strict=True)
        if not pinned.is_file() or not os.access(pinned, os.X_OK):
            return "unusable"
        with pinned.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unusable"
    return digest if digest in digests else "pin_mismatch"


def valid_receipt(receipt: dict[str, Any]) -> bool:
    modes = receipt.get("modes")
    return bool(
        receipt.get("status") == "passed"
        and receipt.get("ci_admission") == "not_qualified"
        and receipt.get("production_authority") == "not_qualified"
        and receipt.get("source_hashes") == source_hashes()
        and isinstance(modes, list)
        and len(modes) == 2
        and all(passed_mode(mode, i, False) for i, mode in enumerate(modes))
    )


def run_lane(
    bao: Path | None,
    chromium: Path,
    certutil: Path,
    *,
    pinchtab: Path | None = None,
    kasm_package: Path | None = None,
    xkasmvnc: Path | None = None,
    evidence_root: Path | None = None,
) -> tuple[dict[str, Any], int]:
    dependencies = {
        "OpenBao": identity(bao, {BAO_SHA256}),
        "Chromium": identity(chromium, set(CHROMIUM_PINS)),
        "certutil": identity(certutil, CERTUTIL_PINS),
        "bubblewrap": identity(Path("/usr/bin/bwrap"), {BWRAP_SHA256}),
    }
    sublane = "not_run"
    reason = "pinned_dependency_unavailable"
    receipt: dict[str, Any] = {}
    native: dict[str, Any] = {
        "PinchTab": {"status": "not_run"},
        "KasmVNC": {"status": "not_run"},
        "linked_headed_session": {"status": "not_run"},
        "passive_view_no_input": "not_run",
        "fenced_handback_after_timeout_and_restart": "not_run",
        "execution_model": "isolated_account_components_and_linked_native_session",
    }
    if bao is not None and all(len(value) == 64 for value in dependencies.values()):
        sublane = "failed"
        reason = "isolated_account_lane_failed"
        try:
            candidate = run(bao, chromium, certutil)
        except Exception:
            # Report no subprocess output, exception details, or local paths.
            pass
        else:
            if valid_receipt(candidate):
                receipt = candidate
                sublane = "passed"
                reason = "native_sublanes_not_run"
    native_paths = (pinchtab, kasm_package, xkasmvnc, evidence_root)
    if (
        sublane == "passed"
        and any(path is not None for path in native_paths)
        and not all(path is not None for path in native_paths)
    ):
        reason = "native_sublane_arguments_incomplete"
    if (
        sublane == "passed"
        and pinchtab is not None
        and kasm_package is not None
        and xkasmvnc is not None
        and evidence_root is not None
    ):
        try:
            head = subprocess.check_output(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                text=True,
                timeout=10,
            ).strip()
            if subprocess.check_output(
                ["git", "-C", str(ROOT), "status", "--porcelain"],
                text=True,
                timeout=10,
            ):
                raise ValueError("source changed")
            native["PinchTab"] = {"status": "failed"}
            native["PinchTab"] = pinch_lane.run(pinchtab, certutil, evidence_root, head)
            native["KasmVNC"] = {"status": "failed"}
            native["KasmVNC"] = kasm_lane.run(
                kasm_package, xkasmvnc, evidence_root, head
            )
            native["linked_headed_session"] = {"status": "failed"}
            native["linked_headed_session"] = linked_lane.run(
                pinchtab,
                kasm_package,
                xkasmvnc,
                certutil,
                evidence_root,
                head,
            )
            if (
                subprocess.check_output(
                    ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                    text=True,
                    timeout=10,
                ).strip()
                != head
            ):
                raise ValueError("source changed")
            native["source_head"] = head
            native["passive_view_no_input"] = "linked_and_component_probes_passed"
            if (
                native["linked_headed_session"].get("synthetic_handback")
                != "pending_denial_after_timeout_and_restart"
            ):
                raise ValueError("synthetic handback receipt incomplete")
            native["fenced_handback_after_timeout_and_restart"] = (
                "synthetic_pending_denial_passed"
            )
            reason = "production_authority_and_active_handback_not_qualified"
        except Exception:
            # Do not export upstream errors, paths or fixture contents.
            reason = "native_sublane_failed"
    issue93_passed = (
        sublane == "passed"
        and native["PinchTab"].get("status")
        == "transport_readback_restart_fence_passed"
        and native["KasmVNC"].get("status")
        == "native_frame_and_server_input_rejection_passed"
        and native["linked_headed_session"].get("status")
        == "linked_headed_submission_passed"
        and native["fenced_handback_after_timeout_and_restart"]
        == "synthetic_pending_denial_passed"
        and isinstance(native.get("source_head"), str)
        and len(native["source_head"]) == 40
    )
    return {
        "schema": "runspindle.browser.live-synthetic.v2",
        "status": "blocked",
        "reason": reason,
        "issue93_conformance": {
            "status": "passed" if issue93_passed else "not_qualified",
            "evidence_class": "pinned_real_upstreams_loopback_synthetic_identities",
            "source_head": native.get("source_head") if issue93_passed else None,
        },
        "dependencies": dependencies,
        "live_account_readback": {"status": sublane, "receipt": receipt},
        "native_gateway": native,
        "production_authority": "not_qualified",
        "ci_admission": "not_qualified",
    }, 78


def issue93_result(report: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Give the requested synthetic lane its own exit without promoting gateway access."""
    passed = report["issue93_conformance"]["status"] == "passed"
    return {
        **report,
        "schema": "runspindle.browser.issue93-synthetic.v1",
        "scope": "pinned_loopback_upstreams_synthetic_identities",
        "status": "passed" if passed else "blocked",
        "reason": "scoped_synthetic_conformance_passed" if passed else report["reason"],
        "gateway_status": "blocked",
    }, 0 if passed else 78


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bao", type=Path)
    parser.add_argument(
        "--chromium", type=Path, default=Path("/usr/lib/chromium/chromium")
    )
    parser.add_argument("--certutil", type=Path, default=Path("/usr/bin/certutil"))
    parser.add_argument("--pinchtab", type=Path)
    parser.add_argument("--kasm-package", type=Path)
    parser.add_argument("--xkasmvnc", type=Path)
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--issue93-only", action="store_true")
    args = parser.parse_args()
    report, code = run_lane(
        args.bao,
        args.chromium,
        args.certutil,
        pinchtab=args.pinchtab,
        kasm_package=args.kasm_package,
        xkasmvnc=args.xkasmvnc,
        evidence_root=args.evidence_root,
    )
    if args.issue93_only:
        report, code = issue93_result(report)
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
