#!/usr/bin/env python3
"""Run Browser #93's implemented live synthetic slice, without production access."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from browser_testing.account_e2e import BAO_SHA256, CHROMIUM_PINS  # noqa: E402
from tools.qualify_account_e2e import passed_mode, source_hashes  # noqa: E402
from tools.run_isolated_account_e2e import BWRAP_SHA256, CERTUTIL_SHA256, run  # noqa: E402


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
    bao: Path | None, chromium: Path, certutil: Path
) -> tuple[dict[str, Any], int]:
    dependencies = {
        "OpenBao": identity(bao, {BAO_SHA256}),
        "Chromium": identity(chromium, set(CHROMIUM_PINS)),
        "certutil": identity(certutil, {CERTUTIL_SHA256}),
        "bubblewrap": identity(Path("/usr/bin/bwrap"), {BWRAP_SHA256}),
    }
    sublane = "not_run"
    reason = "pinned_dependency_unavailable"
    receipt: dict[str, Any] = {}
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
                reason = "native_browser_and_viewer_adapters_not_implemented"
    return {
        "schema": "runspindle.browser.live-synthetic.v1",
        "status": "blocked",
        "reason": reason,
        "dependencies": dependencies,
        "live_account_readback": {"status": sublane, "receipt": receipt},
        "native_gateway": {
            "PinchTab": "not_implemented",
            "KasmVNC": "not_implemented",
            "passive_view_no_input": "not_run",
            "fenced_handback_after_timeout_and_restart": "not_run",
        },
        "production_authority": "not_qualified",
        "ci_admission": "not_qualified",
    }, 78


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bao", type=Path)
    parser.add_argument("--chromium", type=Path, default=Path("/usr/lib/chromium/chromium"))
    parser.add_argument("--certutil", type=Path, default=Path("/usr/bin/certutil"))
    args = parser.parse_args()
    report, code = run_lane(args.bao, args.chromium, args.certutil)
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
