from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace

from browser_runtime.control_leases import PassiveStatus
from browser_runtime.effects import Denied
from tests.test_control_leases import AGENT, HUMAN, ControlFixture, target


class NativeControlScopes(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = ControlFixture(self.tmp.name)
        self.store = self.fixture.store()
        self.addCleanup(self.store.close)
        self.fixture.transition("initialize", None, AGENT, 0)
        self.assertEqual(self.store.transfer("admitted"), "active")

    def test_input_scope_blocks_transfer_until_effect_drains(self) -> None:
        self.fixture.input(AGENT, 1)
        with self.store.native_input_scope(
            "admitted", expected_target=target(1, "command")
        ) as admitted:
            self.assertEqual(admitted, target(1, "command"))
            self.fixture.transition("takeover", AGENT, HUMAN, 1)
            with self.assertRaises(Denied):
                self.store.transfer("admitted")
            self.fixture.input(AGENT, 1)
        self.fixture.transition("takeover", AGENT, HUMAN, 1)
        self.assertEqual(self.store.transfer("admitted"), "active")

    def test_pending_transfer_blocks_stale_native_input(self) -> None:
        self.fixture.transition("takeover", AGENT, HUMAN, 1)
        self.fixture.fence_error = True
        with self.assertRaises(Denied):
            self.store.transfer("admitted")
        self.fixture.input(AGENT, 1)
        with self.assertRaises(Denied):
            with self.store.native_input_scope(
                "admitted", expected_target=target(1, "command")
            ):
                pass
        self.store.close()
        self.store = self.fixture.store()
        self.addCleanup(self.store.close)
        self.fixture.input(AGENT, 1)
        with self.assertRaises(Denied):
            with self.store.native_input_scope(
                "admitted", expected_target=target(1, "command")
            ):
                pass

    def test_expired_native_input_denies_before_transport(self) -> None:
        self.fixture.input(AGENT, 1)
        self.fixture.now = 20.0
        with self.assertRaises(Denied):
            with self.store.native_input_scope(
                "admitted", expected_target=target(1, "command")
            ):
                pass

    def test_input_ticket_for_another_native_tab_or_generation_is_denied(self) -> None:
        self.fixture.input(AGENT, 1)
        expected = target(1, "command")
        for other in (
            replace(expected, frame="another-tab"),
            replace(expected, native_session="another-generation"),
            replace(expected, binding=replace(expected.binding, tab="another-tab")),
        ):
            with self.subTest(other=other):
                with self.assertRaises(Denied):
                    with self.store.native_input_scope(
                        "admitted", expected_target=other
                    ):
                        self.fail("mismatched ticket reached native effect")

    def test_passive_scope_does_not_admit_input_ticket(self) -> None:
        self.fixture.grant = PassiveStatus(target(1, "passive-native"), 20.0)
        with self.store.native_passive_scope("admitted") as admitted:
            self.assertIs(admitted, True)
        self.fixture.input(AGENT, 1)
        with self.assertRaises(Denied):
            with self.store.native_passive_scope("admitted"):
                pass

    def test_pending_handoff_allows_passive_view_but_denies_input_after_restart(
        self,
    ) -> None:
        self.fixture.transition("takeover", AGENT, HUMAN, 1)
        self.fixture.fence_error = True
        with self.assertRaises(Denied):
            self.store.transfer("admitted")
        self.store.close()
        self.store = self.fixture.store()
        self.addCleanup(self.store.close)
        self.fixture.grant = PassiveStatus(target(2, "passive-native"), 20.0)
        with self.store.native_passive_scope("admitted") as admitted:
            self.assertIs(admitted, True)
        self.fixture.input(AGENT, 1)
        with self.assertRaises(Denied):
            with self.store.native_input_scope(
                "admitted", expected_target=target(1, "command")
            ):
                self.fail("pending handoff admitted old input")


if __name__ == "__main__":
    unittest.main()
