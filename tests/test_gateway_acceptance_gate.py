"""The acceptance placeholder reports blockers and never claims product success."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

GATE = Path(__file__).resolve().parents[1] / "tools" / "acceptance_gate.py"


class GatewayAcceptanceGateTests(unittest.TestCase):
    def run_gate(self, *args: str) -> tuple[int, dict[str, Any]]:
        result = subprocess.run(
            (sys.executable, str(GATE), *args),
            capture_output=True,
            check=False,
            text=True,
            timeout=5,
        )
        self.assertEqual(result.stderr, "")
        return result.returncode, json.loads(result.stdout)

    def test_reports_each_missing_product_obligation(self) -> None:
        code, payload = self.run_gate("gateway-test")
        self.assertEqual(code, 78)
        self.assertEqual(payload["status"], "blocked")
        self.assertEqual(payload["product_acceptance"], "not_run")
        self.assertEqual(payload["evidence_class"], "prerequisite_report")
        self.assertEqual(
            {blocker["id"] for blocker in payload["blockers"]},
            {
                "pinned_dependency_stack",
                "scoped_credential_path",
                "same_browser_handoff",
                "independent_effect_readback",
                "lifecycle_and_teardown",
            },
        )
        self.assertTrue(all(row["status"] == "not_run" for row in payload["blockers"]))

    def test_unknown_or_extra_arguments_fail_without_echo(self) -> None:
        for args in ((), ("untrusted-value",), ("gateway-test", "untrusted-value")):
            with self.subTest(args=args):
                code, payload = self.run_gate(*args)
                self.assertEqual(code, 78)
                self.assertEqual(payload["gate"], "unknown")
                self.assertNotIn("untrusted-value", json.dumps(payload))
