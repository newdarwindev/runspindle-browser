from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.gateway_preflight import ROLES

TOOL = Path(__file__).resolve().parents[1] / "tools" / "gateway_preflight.py"


class GatewayPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.candidates = {role: self.root / role for role in ROLES}
        self.pins = self.root / "pins.json"
        self.paths = self.root / "paths.json"
        for role, path in self.candidates.items():
            # Must never execute: if launched this exits with an unrelated status.
            path.write_bytes(f"#!/bin/sh\n# {role}\nexit 91\n".encode())
            path.chmod(0o755)
        self.pins.write_text(
            json.dumps(
                {
                    role: hashlib.sha256(path.read_bytes()).hexdigest()
                    for role, path in self.candidates.items()
                }
            )
        )
        self.paths.write_text(
            json.dumps({role: str(path) for role, path in self.candidates.items()})
        )

    def check(self) -> tuple[int, dict[str, object]]:
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                *("-O",) * sys.flags.optimize,
                str(TOOL),
                "--reviewed-pins",
                str(self.pins),
                "--candidate-paths",
                str(self.paths),
            ],
            capture_output=True,
            check=False,
            timeout=5,
            text=True,
        )
        self.assertEqual(result.stderr, "")
        self.assertNotIn(str(self.root), result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["gateway_status"], "blocked")
        self.assertEqual(report["product_acceptance"], "not_run")
        return result.returncode, dict(report)

    def test_all_pins_match_without_starting_or_qualifying_gateway(self) -> None:
        code, report = self.check()
        self.assertEqual(code, 0)
        self.assertEqual(report["artifact_check"], "pins_match")
        self.assertEqual(report["roles"], dict.fromkeys(ROLES, "match"))

    def test_rejects_substitution_mode_symlink_fifo_alias_and_missing(self) -> None:
        self.candidates["openbao"].write_text("different")
        self.candidates["chromium"].chmod(0o644)
        self.candidates["pinchtab"].unlink()
        self.candidates["pinchtab"].symlink_to(self.candidates["openbao"])
        self.candidates["kasmvnc"].unlink()
        os.mkfifo(self.candidates["kasmvnc"])
        self.candidates["pinchtab_adapter"].unlink()
        os.link(self.candidates["openbao"], self.candidates["pinchtab_adapter"])
        self.candidates["kasmvnc_adapter"].unlink()
        code, report = self.check()
        self.assertEqual(code, 2)
        self.assertEqual(
            report["roles"],
            {
                "openbao": "digest_mismatch",
                "chromium": "not_executable",
                "pinchtab": "not_regular",
                "kasmvnc": "not_regular",
                "pinchtab_adapter": "duplicate_artifact",
                "kasmvnc_adapter": "unavailable",
            },
        )

    def test_rejects_missing_malformed_duplicate_and_unreviewed_pins(self) -> None:
        original = self.pins.read_text()
        self.pins.unlink()
        self.assertEqual(self.check()[0], 2)
        for invalid in (
            "{}",
            original[:-1] + ', "openbao": "duplicate"}',
            json.dumps(dict.fromkeys(ROLES, "0" * 64)),
        ):
            with self.subTest(config=invalid):
                self.pins.write_text(invalid)
                code, report = self.check()
                self.assertEqual(code, 2)
                self.assertEqual(
                    report["artifact_check"], "invalid_or_missing_configuration"
                )
