from __future__ import annotations

import json
import tempfile
import threading
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar, cast
from unittest.mock import patch

from browser_runtime.control_leases import Holder
from browser_runtime.credentials import Target
from browser_runtime.effects import Denied
from browser_runtime.pinchtab_native import (
    NativeDenied,
    PinchTabNative,
    PinchTabServerBinding,
)
from tests.test_control_leases import AGENT, HUMAN, ControlFixture, target


class Fixture(BaseHTTPRequestHandler):
    calls: list[tuple[str, str, bytes]] = []
    profile = "prof_1"
    tab = "tab_1"
    tab_instance = "inst_1"
    url = "https://example.test/site"
    navigation_url: str | None = None
    popup_tab = False
    resolved_tab: str | None = "tab_1"
    action_resolved_tab: str | None = None
    action_probe: ClassVar[Callable[[], None] | None] = None
    stale_tab_reads_after_action = 0
    stale_tab_reads_remaining = 0
    snapshot_failures_after_action = 0
    snapshot_failures_remaining = 0
    prior_url = "https://example.test/site"
    action_status = 200
    action_result: object = {"success": True, "result": {}}
    snapshot_result: dict[str, object] = {
        "url": "https://example.test/site",
        "nodes": [{"ref": "e5"}],
        "count": 1,
        "vocabularyToken": "ep_ABCDEFGHIJKLMNOPQRST",
    }

    def log_message(self, *_args: object) -> None:
        pass

    def send(self, value: object, status: int = 200) -> None:
        raw = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if self.path == "/tabs/tab_1/snapshot" and self.resolved_tab is not None:
            self.send_header("X-PinchTab-Tab-Id", self.resolved_tab)
        if self.path == "/tabs/tab_1/action" and self.action_resolved_tab is not None:
            self.send_header("X-PinchTab-Tab-Id", self.action_resolved_tab)
        self.end_headers()
        self.wfile.write(raw)

    def handle_route(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.calls.append((self.command, self.path, body))
        if self.headers.get("Authorization") != "Bearer synthetic-token":
            self.send({}, 401)
        elif self.path == "/instances/inst_1":
            self.send({"id": "inst_1", "profileId": self.profile, "status": "running"})
        elif self.path == "/instances/inst_1/tabs?fresh=1":
            tab_url = self.url
            if type(self).stale_tab_reads_remaining:
                tab_url = self.prior_url
                type(self).stale_tab_reads_remaining -= 1
            tabs = [{"id": self.tab, "instanceId": self.tab_instance, "url": tab_url}]
            if self.popup_tab:
                tabs.append(
                    {
                        "id": "other_tab",
                        "instanceId": self.tab_instance,
                        "url": "https://example.test/popup",
                    }
                )
            self.send(tabs)
        elif self.path == "/tabs/tab_1/snapshot":
            if type(self).snapshot_failures_remaining:
                type(self).snapshot_failures_remaining -= 1
                self.send({}, 500)
                return
            self.send(self.snapshot_result)
        elif self.path == "/tabs/tab_1/action":
            if type(self).action_probe is not None:
                cast(Callable[[], None], type(self).action_probe)()
            if self.navigation_url is not None:
                type(self).prior_url = self.url
                type(self).url = self.navigation_url
                type(self).snapshot_result = {
                    **self.snapshot_result,
                    "url": self.navigation_url,
                }
                type(self).stale_tab_reads_remaining = self.stale_tab_reads_after_action
                type(
                    self
                ).snapshot_failures_remaining = self.snapshot_failures_after_action
            if self.action_result == {"success": True, "result": {"popupOpened": True}}:
                type(self).popup_tab = True
            self.send(self.action_result, self.action_status)
        else:
            self.send({}, 404)

    do_GET: ClassVar[Callable[[Fixture], None]] = handle_route
    do_POST: ClassVar[Callable[[Fixture], None]] = handle_route


class PinchTabTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        Fixture.calls = []
        Fixture.profile = "prof_1"
        Fixture.tab = "tab_1"
        Fixture.tab_instance = "inst_1"
        Fixture.url = "https://example.test/site"
        Fixture.navigation_url = None
        Fixture.popup_tab = False
        Fixture.resolved_tab = "tab_1"
        Fixture.action_resolved_tab = None
        Fixture.action_probe = None
        Fixture.stale_tab_reads_after_action = 0
        Fixture.stale_tab_reads_remaining = 0
        Fixture.snapshot_failures_after_action = 0
        Fixture.snapshot_failures_remaining = 0
        Fixture.prior_url = "https://example.test/site"
        Fixture.action_status = 200
        Fixture.action_result = {"success": True, "result": {}}
        Fixture.snapshot_result = {
            "url": "https://example.test/site",
            "nodes": [{"ref": "e5"}],
            "count": 1,
            "vocabularyToken": "ep_ABCDEFGHIJKLMNOPQRST",
        }
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.binding = PinchTabServerBinding(
            1,
            "127.0.0.1",
            self.server.server_port,
            "0" * 64,
            "fixture",
            "fixture",
        )
        self.binding_patch = patch.object(PinchTabServerBinding, "verify")
        self.binding_verify = self.binding_patch.start()
        self.target = replace(
            target(1, "command"),
            binding=replace(
                target(1, "command").binding,
                browser="inst_1",
                tab="tab_1",
                origin="https://example.test",
            ),
            native_session="pinchtab-1-fixture",
            frame="tab_1",
            frame_origin="https://example.test",
        )
        self.client = PinchTabNative(
            host="127.0.0.1",
            port=self.server.server_port,
            token="synthetic-token",
            instance_id="inst_1",
            profile_id="prof_1",
            tab_id="tab_1",
            expected_origin="https://example.test",
            server_binding=self.binding,
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.binding_patch.stop()

    def _transition(
        self,
        authority: ControlFixture,
        action: str,
        source: Holder | None,
        destination: Holder,
        epoch: int,
    ) -> None:
        ticket = authority.transition(action, source, destination, epoch)
        authority.grant = replace(
            ticket,
            target=replace(
                self.target,
                binding=replace(
                    self.target.binding,
                    epoch=epoch + 1,
                    operation=f"transfer-{epoch + 1}",
                ),
            ),
        )

    def _input(self, authority: ControlFixture, holder: Holder, epoch: int) -> None:
        ticket = authority.input(holder, epoch)
        authority.grant = replace(
            ticket,
            effect=replace(
                ticket.effect,
                target=replace(
                    self.target, binding=replace(self.target.binding, epoch=epoch)
                ),
            ),
        )

    def test_changed_server_binding_denies_before_http(self) -> None:
        self.binding_verify.side_effect = NativeDenied("native server binding denied")
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(Fixture.calls, [])

    def test_listener_replaced_during_connect_denies_before_post(self) -> None:
        self.binding_verify.side_effect = [
            None,
            NativeDenied("native server binding denied"),
        ]
        with self.assertRaises(NativeDenied):
            self.client._request("POST", "/tabs/tab_1/action", {"kind": "click"})
        self.assertEqual(Fixture.calls, [])

    def test_exact_bound_snapshot_and_one_native_action(self) -> None:
        result = self.client.action(
            kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
        )
        self.assertEqual(result.url, "https://example.test/site")
        self.assertEqual(len(result.snapshot_sha256), 64)
        self.assertEqual(
            [x[:2] for x in Fixture.calls],
            [
                ("GET", "/instances/inst_1"),
                ("GET", "/instances/inst_1/tabs?fresh=1"),
                ("GET", "/tabs/tab_1/snapshot"),
                ("POST", "/tabs/tab_1/action"),
                ("GET", "/instances/inst_1"),
                ("GET", "/instances/inst_1/tabs?fresh=1"),
                ("GET", "/tabs/tab_1/snapshot"),
            ],
        )
        self.assertEqual(
            json.loads(Fixture.calls[3][2]),
            {
                "kind": "click",
                "ref": "e5",
                "vocab": "ep_ABCDEFGHIJKLMNOPQRST",
                "vocabTab": "tab_1",
                "autoSwitch": False,
            },
        )

    def test_changed_profile_or_tab_denies_before_action(self) -> None:
        for attribute, value in (
            ("profile", "prof_other"),
            ("tab", "tab_other"),
            ("tab_instance", "inst_other"),
        ):
            with self.subTest(attribute=attribute):
                setattr(Fixture, attribute, value)
                Fixture.calls = []
                with self.assertRaises(NativeDenied):
                    self.client.action(
                        kind="click",
                        ref="e5",
                        input_scope=lambda: nullcontext(self.target),
                    )
                self.assertFalse(
                    any(method == "POST" for method, _, _ in Fixture.calls)
                )
                setattr(
                    Fixture,
                    attribute,
                    {"profile": "prof_1", "tab": "tab_1", "tab_instance": "inst_1"}[
                        attribute
                    ],
                )

    def test_rejects_remote_endpoint_and_unbounded_action(self) -> None:
        with self.assertRaises(NativeDenied):
            PinchTabNative(
                host="example.com",
                port=9867,
                token="x",
                instance_id="inst_1",
                profile_id="prof_1",
                tab_id="tab_1",
                expected_origin="https://example.test",
                server_binding=self.binding,
            )
        with self.assertRaises(NativeDenied):
            PinchTabNative(
                host="127.0.0.1",
                port=9867,
                token="x",
                instance_id="inst_1",
                profile_id="prof_1",
                tab_id="tab_1",
                expected_origin="https://@example.test",
                server_binding=self.binding,
            )
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="evaluate", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(Fixture.calls, [])

    def test_missing_input_grant_denies_without_request(self) -> None:
        # Intentionally return an invalid grant to exercise runtime validation.
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click",
                ref="e5",
                input_scope=lambda: nullcontext(cast(Target, False)),
            )
        self.assertEqual(Fixture.calls, [])

    def test_ticket_for_other_native_binding_denies_before_http(self) -> None:
        for other in (
            True,
            replace(self.target, native_session="pinchtab-2-fixture"),
            replace(
                self.target, binding=replace(self.target.binding, browser="inst_2")
            ),
            replace(self.target, binding=replace(self.target.binding, tab="tab_2")),
            replace(self.target, frame="tab_2"),
            replace(self.target, frame_origin="https://other.test"),
        ):
            with self.subTest(other=other):
                with self.assertRaises(NativeDenied):
                    self.client.action(
                        kind="click",
                        ref="e5",
                        input_scope=lambda: nullcontext(cast(Target, other)),
                    )
                self.assertEqual(Fixture.calls, [])

    def test_input_scope_covers_entire_effect_and_readback(self) -> None:
        active = False

        @contextmanager
        def scope() -> Iterator[Target]:
            nonlocal active
            active = True
            try:
                yield self.target
            finally:
                active = False

        original = Fixture.handle_route

        def checked_route(handler: Fixture) -> None:
            self.assertTrue(active)
            original(handler)

        Fixture.do_GET = checked_route
        Fixture.do_POST = checked_route
        try:
            self.client.action(kind="click", ref="e5", input_scope=scope)
        finally:
            Fixture.do_GET = original
            Fixture.do_POST = original
        self.assertFalse(active)

    def test_non_success_action_is_not_retried(self) -> None:
        Fixture.action_status = 307
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)

    def test_false_or_missing_success_envelope_is_denied_without_retry(self) -> None:
        for response in ({"success": False}, {"ok": True}, {}):
            with self.subTest(response=response):
                Fixture.calls = []
                Fixture.action_result = response
                with self.assertRaises(NativeDenied):
                    self.client.action(
                        kind="click",
                        ref="e5",
                        input_scope=lambda: nullcontext(self.target),
                    )
                self.assertEqual(
                    sum(method == "POST" for method, _, _ in Fixture.calls), 1
                )

    def test_popup_switch_result_is_not_reported_as_bound_tab_success(self) -> None:
        Fixture.action_result = {
            "success": True,
            "result": {"switchedToTab": "other_tab"},
        }
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)

    def test_snapshot_resolved_tab_header_must_match_bound_tab(self) -> None:
        for resolved in (None, "other_tab"):
            with self.subTest(resolved=resolved):
                Fixture.calls = []
                Fixture.resolved_tab = resolved
                with self.assertRaises(NativeDenied):
                    self.client.action(
                        kind="click",
                        ref="e5",
                        input_scope=lambda: nullcontext(self.target),
                    )
                self.assertFalse(
                    any(method == "POST" for method, _, _ in Fixture.calls)
                )

    def test_action_resolved_tab_header_cannot_name_another_tab(self) -> None:
        Fixture.action_resolved_tab = "other_tab"
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)

    def test_new_tab_inventory_is_not_reported_as_bound_tab_success(self) -> None:
        Fixture.action_result = {"success": True, "result": {"popupOpened": True}}
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)

    def test_unbound_or_stale_snapshot_denies_before_action(self) -> None:
        good = Fixture.snapshot_result
        for changed in (
            {**good, "url": "https://example.test/other"},
            {**good, "nodes": [], "count": 0},
            {**good, "nodes": [{"ref": "e5"}, {"ref": "e5"}], "count": 2},
            {**good, "vocabularyToken": ""},
            {**good, "truncated": True},
        ):
            with self.subTest(snapshot=changed):
                Fixture.calls = []
                Fixture.snapshot_result = changed
                with self.assertRaises(NativeDenied):
                    self.client.action(
                        kind="click",
                        ref="e5",
                        input_scope=lambda: nullcontext(self.target),
                    )
                self.assertFalse(
                    any(method == "POST" for method, _, _ in Fixture.calls)
                )

    def test_same_origin_navigation_is_observed_after_click(self) -> None:
        Fixture.navigation_url = "https://example.test/confirmation"
        result = self.client.action(
            kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
        )
        self.assertEqual(result.url, Fixture.navigation_url)

    def test_navigation_settles_by_read_only_retry_without_resubmission(self) -> None:
        Fixture.navigation_url = "https://example.test/confirmation"
        Fixture.stale_tab_reads_after_action = 1
        result = self.client.action(
            kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
        )
        self.assertEqual(result.url, Fixture.navigation_url)
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)
        self.assertEqual(
            sum(
                path == "/instances/inst_1/tabs?fresh=1" for _, path, _ in Fixture.calls
            ),
            3,
        )

    def test_snapshot_context_loss_after_action_retries_read_only(self) -> None:
        Fixture.navigation_url = "https://example.test/confirmation"
        Fixture.snapshot_failures_after_action = 1
        result = self.client.action(
            kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
        )
        self.assertEqual(result.url, Fixture.navigation_url)
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)
        self.assertEqual(
            sum(path == "/tabs/tab_1/snapshot" for _, path, _ in Fixture.calls), 3
        )

    def test_persistent_snapshot_context_loss_denies_without_resubmission(self) -> None:
        Fixture.navigation_url = "https://example.test/confirmation"
        Fixture.snapshot_failures_after_action = 100
        client = PinchTabNative(
            host="127.0.0.1",
            port=self.server.server_port,
            token="synthetic-token",
            instance_id="inst_1",
            profile_id="prof_1",
            tab_id="tab_1",
            expected_origin="https://example.test",
            server_binding=self.binding,
            timeout=0.15,
        )
        with self.assertRaises(NativeDenied):
            client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)

    def test_snapshot_context_loss_before_action_denies_without_post(self) -> None:
        Fixture.snapshot_failures_remaining = 1
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 0)

    def test_navigation_that_never_settles_denies_without_resubmission(self) -> None:
        Fixture.navigation_url = "https://example.test/confirmation"
        Fixture.stale_tab_reads_after_action = 100
        client = PinchTabNative(
            host="127.0.0.1",
            port=self.server.server_port,
            token="synthetic-token",
            instance_id="inst_1",
            profile_id="prof_1",
            tab_id="tab_1",
            expected_origin="https://example.test",
            server_binding=self.binding,
            timeout=0.15,
        )
        with self.assertRaises(NativeDenied):
            client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)

    def test_cross_origin_navigation_is_denied_after_click(self) -> None:
        Fixture.navigation_url = "https://elsewhere.test/confirmation"
        with self.assertRaises(NativeDenied):
            self.client.action(
                kind="click", ref="e5", input_scope=lambda: nullcontext(self.target)
            )
        self.assertEqual(sum(method == "POST" for method, _, _ in Fixture.calls), 1)

    def test_durable_pending_transfer_blocks_http_after_store_restart(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            authority = ControlFixture(root)
            authority.observed = self.target
            store = authority.store()
            try:
                self._transition(authority, "initialize", None, AGENT, 0)
                self.assertEqual(store.transfer("admitted"), "active")
                self._input(authority, AGENT, 1)
                self.client.action(
                    kind="click",
                    ref="e5",
                    input_scope=lambda: store.native_input_scope(
                        "admitted", expected_target=self.target
                    ),
                )
                self.assertEqual(
                    sum(method == "POST" for method, _, _ in Fixture.calls), 1
                )

                self._transition(authority, "takeover", AGENT, HUMAN, 1)
                authority.fence_error = True
                with self.assertRaises(Denied):
                    store.transfer("admitted")
                store.close()
                store = authority.store()
                self._input(authority, AGENT, 1)
                Fixture.calls = []
                with self.assertRaises(Denied):
                    self.client.action(
                        kind="click",
                        ref="e5",
                        input_scope=lambda: store.native_input_scope(
                            "admitted", expected_target=self.target
                        ),
                    )
                self.assertEqual(Fixture.calls, [])
            finally:
                store.close()

    def test_inflight_http_click_blocks_transfer_until_readback_finishes(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            authority = ControlFixture(root)
            authority.observed = self.target
            store = authority.store()
            try:
                self._transition(authority, "initialize", None, AGENT, 0)
                self.assertEqual(store.transfer("admitted"), "active")
                self._input(authority, AGENT, 1)
                probe_results = []

                def probe() -> None:
                    self._transition(authority, "takeover", AGENT, HUMAN, 1)
                    try:
                        try:
                            store.transfer("admitted")
                        except Denied:
                            probe_results.append("blocked")
                        else:
                            probe_results.append("transferred_during_input")
                    finally:
                        # Restore the admitted ticket for the input scope's
                        # post-action check before the HTTP response is sent.
                        self._input(authority, AGENT, 1)

                Fixture.action_probe = probe
                self.client.action(
                    kind="click",
                    ref="e5",
                    input_scope=lambda: store.native_input_scope(
                        "admitted", expected_target=self.target
                    ),
                )
                self.assertEqual(probe_results, ["blocked"])
                self._transition(authority, "takeover", AGENT, HUMAN, 1)
                self.assertEqual(store.transfer("admitted"), "active")
                self.assertEqual(
                    sum(method == "POST" for method, _, _ in Fixture.calls), 1
                )
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
