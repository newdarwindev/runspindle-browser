from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from tools import live_gateway_acceptance as lane
from tools.qualify_account_e2e import evidence_class, source_hashes


class LiveGatewayAcceptance(unittest.TestCase):
    def run_lane(self):
        return lane.run_lane(Path("synthetic-bao"), Path("chromium"), Path("certutil"))

    @patch.object(lane, "run")
    @patch.object(lane, "identity", return_value="pin_mismatch")
    def test_missing_prerequisite_never_starts_a_worker(self, _identity, run):
        result, code = self.run_lane()
        self.assertEqual(code, 78)
        self.assertEqual(result["live_account_readback"]["status"], "not_run")
        self.assertEqual(result["native_gateway"]["passive_view_no_input"], "not_run")
        run.assert_not_called()

    @patch.object(lane, "run", side_effect=RuntimeError("SYNTHETIC_NEVER_PRINT"))
    @patch.object(lane, "identity", return_value="a" * 64)
    def test_worker_failure_is_not_pass_and_does_not_leak(self, _identity, _run):
        result, code = self.run_lane()
        self.assertEqual(code, 78)
        self.assertEqual(result["live_account_readback"]["status"], "failed")
        self.assertNotIn("SYNTHETIC_NEVER_PRINT", str(result))

    @patch.object(lane, "run")
    @patch.object(lane, "identity", return_value="a" * 64)
    def test_verified_account_pass_never_upgrades_the_native_gateway(self, _identity, run):
        modes = [
            {
                "status": "passed",
                "tests": 2,
                "failures": 0,
                "errors": 0,
                "skipped": 0,
                "private_output_canary_detected": False,
                "optimization": i,
                "evidence_class": evidence_class(False),
                "error_locations": [],
            }
            for i in range(2)
        ]
        run.return_value = {
            "status": "passed",
            "modes": modes,
            "source_hashes": source_hashes(),
            "ci_admission": "not_qualified",
            "production_authority": "not_qualified",
        }
        result, code = self.run_lane()
        self.assertEqual(code, 78)
        self.assertEqual(result["live_account_readback"]["status"], "passed")
        self.assertEqual(result["native_gateway"]["KasmVNC"], "not_implemented")
        modes[1]["skipped"] = 1
        result, _ = self.run_lane()
        self.assertEqual(result["live_account_readback"]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
