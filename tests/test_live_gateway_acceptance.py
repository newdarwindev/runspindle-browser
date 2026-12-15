from __future__ import annotations

import subprocess
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from tools import live_gateway_acceptance as lane
from tools import run_isolated_kasmvnc_native as kasm_lane
from tools import run_isolated_linked_native as linked_lane
from tools import run_isolated_pinchtab_native as pinch_lane
from tools.qualify_account_e2e import evidence_class, source_hashes


class LiveGatewayAcceptance(unittest.TestCase):
    def run_lane(self) -> tuple[dict[str, Any], int]:
        return lane.run_lane(Path("synthetic-bao"), Path("chromium"), Path("certutil"))

    def account_receipt(self) -> dict[str, Any]:
        return {
            "status": "passed",
            "modes": [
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
            ],
            "source_hashes": source_hashes(),
            "ci_admission": "not_qualified",
            "production_authority": "not_qualified",
        }

    @patch.object(lane, "run")
    @patch.object(lane, "identity", return_value="pin_mismatch")
    def test_missing_prerequisite_never_starts_a_worker(
        self, _identity: MagicMock, run: MagicMock
    ) -> None:
        result, code = self.run_lane()
        self.assertEqual(code, 78)
        self.assertEqual(result["live_account_readback"]["status"], "not_run")
        self.assertEqual(result["native_gateway"]["passive_view_no_input"], "not_run")
        self.assertEqual(result["issue93_conformance"]["status"], "not_qualified")
        run.assert_not_called()

    @patch.object(lane, "run", side_effect=RuntimeError("SYNTHETIC_NEVER_PRINT"))
    @patch.object(lane, "identity", return_value="a" * 64)
    def test_worker_failure_is_not_pass_and_does_not_leak(
        self, _identity: MagicMock, _run: MagicMock
    ) -> None:
        result, code = self.run_lane()
        self.assertEqual(code, 78)
        self.assertEqual(result["live_account_readback"]["status"], "failed")
        self.assertNotIn("SYNTHETIC_NEVER_PRINT", str(result))

    @patch.object(lane, "run")
    @patch.object(lane, "identity", return_value="a" * 64)
    def test_verified_account_pass_never_upgrades_the_native_gateway(
        self, _identity: MagicMock, run: MagicMock
    ) -> None:
        run.return_value = self.account_receipt()
        result, code = self.run_lane()
        self.assertEqual(code, 78)
        self.assertEqual(result["live_account_readback"]["status"], "passed")
        self.assertEqual(result["native_gateway"]["KasmVNC"]["status"], "not_run")
        run.return_value["modes"][1]["skipped"] = 1
        result, _ = self.run_lane()
        self.assertEqual(result["live_account_readback"]["status"], "failed")

    def test_linked_pinned_sublanes_do_not_claim_production_authority(self) -> None:
        head = "a" * 40
        with (
            patch.object(lane, "identity", return_value="b" * 64),
            patch.object(lane, "run", return_value=self.account_receipt()),
            patch.object(
                subprocess,
                "check_output",
                side_effect=[head + "\n", "", head + "\n"],
            ),
            patch.object(
                pinch_lane,
                "run",
                return_value={
                    "status": "transport_readback_restart_fence_passed",
                    "receipt_sha256": "c" * 64,
                },
            ) as pinch,
            patch.object(
                kasm_lane,
                "run",
                return_value={
                    "status": "native_frame_and_server_input_rejection_passed",
                    "receipt_sha256": "d" * 64,
                },
            ) as kasm,
            patch.object(
                linked_lane,
                "run",
                return_value={
                    "status": "linked_headed_submission_passed",
                    "receipt_sha256": "e" * 64,
                    "synthetic_handback": "pending_denial_after_timeout_and_restart",
                },
            ) as linked,
        ):
            result, code = lane.run_lane(
                Path("bao"),
                Path("chromium"),
                Path("certutil"),
                pinchtab=Path("pinchtab"),
                kasm_package=Path("package"),
                xkasmvnc=Path("xkasmvnc"),
                evidence_root=Path("evidence"),
            )
        self.assertEqual(code, 78)
        self.assertEqual(result["schema"], "runspindle.browser.live-synthetic.v2")
        self.assertEqual(
            result["reason"], "production_authority_and_active_handback_not_qualified"
        )
        self.assertEqual(
            result["issue93_conformance"],
            {
                "status": "passed",
                "evidence_class": "pinned_real_upstreams_loopback_synthetic_identities",
                "source_head": head,
            },
        )
        self.assertEqual(result["native_gateway"]["source_head"], head)
        self.assertEqual(
            result["native_gateway"]["PinchTab"]["receipt_sha256"], "c" * 64
        )
        self.assertEqual(
            result["native_gateway"]["KasmVNC"]["receipt_sha256"], "d" * 64
        )
        self.assertEqual(
            result["native_gateway"]["linked_headed_session"]["receipt_sha256"],
            "e" * 64,
        )
        self.assertEqual(
            result["native_gateway"]["fenced_handback_after_timeout_and_restart"],
            "synthetic_pending_denial_passed",
        )
        self.assertEqual(result["production_authority"], "not_qualified")
        self.assertEqual(pinch.call_count, 1)
        self.assertEqual(kasm.call_count, 1)
        self.assertEqual(linked.call_count, 1)

    def test_linked_failure_keeps_prior_receipts_and_does_not_leak(self) -> None:
        head = "a" * 40
        with (
            patch.object(lane, "identity", return_value="b" * 64),
            patch.object(lane, "run", return_value=self.account_receipt()),
            patch.object(subprocess, "check_output", side_effect=[head + "\n", ""]),
            patch.object(
                pinch_lane,
                "run",
                return_value={"status": "transport_readback_restart_fence_passed"},
            ),
            patch.object(
                kasm_lane,
                "run",
                return_value={
                    "status": "native_frame_and_server_input_rejection_passed"
                },
            ),
            patch.object(
                linked_lane,
                "run",
                side_effect=RuntimeError("SYNTHETIC_PRIVATE_LINKED_LOG"),
            ),
        ):
            result, code = lane.run_lane(
                Path("bao"),
                Path("chromium"),
                Path("certutil"),
                pinchtab=Path("pinchtab"),
                kasm_package=Path("package"),
                xkasmvnc=Path("xkasmvnc"),
                evidence_root=Path("evidence"),
            )
        self.assertEqual(code, 78)
        self.assertEqual(result["reason"], "native_sublane_failed")
        self.assertEqual(result["issue93_conformance"]["status"], "not_qualified")
        self.assertEqual(
            result["native_gateway"]["linked_headed_session"]["status"], "failed"
        )
        self.assertEqual(
            result["native_gateway"]["KasmVNC"]["status"],
            "native_frame_and_server_input_rejection_passed",
        )
        self.assertNotIn("SYNTHETIC_PRIVATE_LINKED_LOG", str(result))

    def test_linked_success_without_handback_receipt_cannot_upgrade_report(
        self,
    ) -> None:
        head = "a" * 40
        with (
            patch.object(lane, "identity", return_value="b" * 64),
            patch.object(lane, "run", return_value=self.account_receipt()),
            patch.object(subprocess, "check_output", side_effect=[head + "\n", ""]),
            patch.object(
                pinch_lane,
                "run",
                return_value={"status": "transport_readback_restart_fence_passed"},
            ),
            patch.object(
                kasm_lane,
                "run",
                return_value={
                    "status": "native_frame_and_server_input_rejection_passed"
                },
            ),
            patch.object(
                linked_lane,
                "run",
                return_value={"status": "linked_headed_submission_passed"},
            ),
        ):
            result, code = lane.run_lane(
                Path("bao"),
                Path("chromium"),
                Path("certutil"),
                pinchtab=Path("pinchtab"),
                kasm_package=Path("package"),
                xkasmvnc=Path("xkasmvnc"),
                evidence_root=Path("evidence"),
            )
        self.assertEqual(code, 78)
        self.assertEqual(result["reason"], "native_sublane_failed")
        self.assertEqual(
            result["native_gateway"]["fenced_handback_after_timeout_and_restart"],
            "not_run",
        )

    def test_native_failure_is_sanitized_and_keeps_prior_receipt(self) -> None:
        head = "a" * 40
        with (
            patch.object(lane, "identity", return_value="b" * 64),
            patch.object(lane, "run", return_value=self.account_receipt()),
            patch.object(subprocess, "check_output", side_effect=[head + "\n", ""]),
            patch.object(
                pinch_lane,
                "run",
                return_value={"status": "transport_readback_restart_fence_passed"},
            ),
            patch.object(
                kasm_lane, "run", side_effect=RuntimeError("SYNTHETIC_PRIVATE_LOG")
            ),
        ):
            result, code = lane.run_lane(
                Path("bao"),
                Path("chromium"),
                Path("certutil"),
                pinchtab=Path("pinchtab"),
                kasm_package=Path("package"),
                xkasmvnc=Path("xkasmvnc"),
                evidence_root=Path("evidence"),
            )
        self.assertEqual(code, 78)
        self.assertEqual(result["reason"], "native_sublane_failed")
        self.assertEqual(
            result["native_gateway"]["PinchTab"]["status"],
            "transport_readback_restart_fence_passed",
        )
        self.assertEqual(result["native_gateway"]["KasmVNC"]["status"], "failed")
        self.assertNotIn("SYNTHETIC_PRIVATE_LOG", str(result))

    def test_issue93_exit_is_scoped_to_synthetic_conformance(self) -> None:
        passed = {
            "reason": "production_authority_and_active_handback_not_qualified",
            "issue93_conformance": {"status": "passed"},
            "production_authority": "not_qualified",
            "ci_admission": "not_qualified",
        }
        result, code = lane.issue93_result(passed)
        self.assertEqual((code, result["status"]), (0, "passed"))
        self.assertEqual(result["schema"], "runspindle.browser.issue93-synthetic.v1")
        self.assertEqual(result["gateway_status"], "blocked")
        self.assertEqual(result["production_authority"], "not_qualified")
        self.assertEqual(result["ci_admission"], "not_qualified")
        failed = {**passed, "issue93_conformance": {"status": "not_qualified"}}
        result, code = lane.issue93_result(failed)
        self.assertEqual((code, result["status"]), (78, "blocked"))


if __name__ == "__main__":
    unittest.main()
