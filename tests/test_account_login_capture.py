"""Offline checks for the fixture's authenticated per-attempt capture."""

import hashlib
import json
import time
import unittest
from collections.abc import Callable
from dataclasses import replace
from typing import cast
from unittest.mock import Mock, create_autospec

from browser_runtime.autosave import Autosave, Login
from browser_runtime.credentials import Grant, Target
from browser_runtime.effects import Binding
from browser_testing.account_e2e import AccountBrowser, LoginCapture
from tests.test_account_e2e import Authority

ORIGIN = "https://127.0.0.1:4444"
USER = "synthetic-account"
ATTEMPT = "a" * 48
SECRET = "SYNTHETIC_OFFLINE_PASSWORD"


class LoginCaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.browser = create_autospec(AccountBrowser, instance=True)
        self.frame = {
            "id": "main",
            "securityOrigin": ORIGIN,
            "url": ORIGIN + "/private",
        }
        self.browser.observe_frame.return_value = self.frame
        self.browser.submit_login.return_value = (USER, SECRET, ATTEMPT)
        self.browser.request.return_value = [
            200,
            json.dumps({"user": USER, "attempt": ATTEMPT}),
        ]
        self.grant = Grant(
            Target(
                Binding("fixture", USER, "first", "tab", "login", 1, "save", 1, ORIGIN),
                "first",
                self.frame["id"],
                ORIGIN,
            ),
            "account-password",
            time.monotonic() + 30,
        )

    def test_exact_attempt_is_consumed_once(self) -> None:
        capture = LoginCapture(self.browser, self.grant, True)
        self.assertEqual(capture.submit("private"), ATTEMPT)
        login = capture.take(self.grant)
        self.assertTrue(login.authenticated)
        self.assertEqual((login.username, login.password), (USER, SECRET))
        self.browser.submit_login.assert_called_once_with(ORIGIN, "private")
        self.browser.request.assert_called_once_with("/whoami")
        with self.assertRaises(RuntimeError):
            capture.take(self.grant)
        with self.assertRaises(RuntimeError):
            capture.submit("private")

    def test_no_opt_in_does_not_capture_credentials(self) -> None:
        capture = LoginCapture(self.browser, self.grant, False)
        self.assertIsNone(capture.submit("private"))
        self.browser.submit.assert_called_once_with("private")
        self.browser.submit_login.assert_not_called()
        self.browser.request.assert_not_called()

    def test_fence_denies_identity_scope_and_expiry_before_effect_admission(
        self,
    ) -> None:
        for observed, frame, expired in (
            ({"user": "other-account", "attempt": ATTEMPT}, self.frame, False),
            ({"user": USER, "attempt": "b" * 48}, self.frame, False),
            (
                {"user": USER, "attempt": ATTEMPT},
                {**self.frame, "securityOrigin": "https://other.invalid"},
                False,
            ),
            (
                {"user": USER, "attempt": ATTEMPT},
                {**self.frame, "url": "https://other.invalid/private"},
                False,
            ),
            ({"user": USER, "attempt": ATTEMPT}, self.frame, True),
        ):
            with self.subTest(observed=observed, frame=frame, expired=expired):
                self.browser.observe_frame.return_value = self.frame
                authority = Authority(self.browser, ORIGIN, "save", "first")
                authority.bind_attempt(ATTEMPT)
                if expired:
                    authority.grant = replace(
                        authority.grant, deadline=time.monotonic() - 1
                    )
                self.browser.observe_frame.return_value = frame
                self.browser.request.return_value = [200, json.dumps(observed)]
                self.browser.request.reset_mock()
                effects, writer, capture = Mock(), Mock(), Mock()
                helper = Autosave(
                    effects,
                    authority=authority,
                    writer=writer,
                    consent=authority.consent,
                    capture=capture,
                )
                self.assertEqual(helper.run(authority.ticket), "not_saved")
                effects.execute.assert_not_called()
                writer.write.assert_not_called()
                capture.assert_not_called()
                if frame != self.frame:
                    self.browser.request.assert_not_called()

    def test_read_only_reuse_authority_cannot_admit_autosave(self) -> None:
        authority = Authority(
            self.browser, ORIGIN, "reuse", "second", require_attempt=False
        )
        effects, writer, capture = Mock(), Mock(), Mock()
        helper = Autosave(
            effects,
            authority=authority,
            writer=writer,
            consent=authority.consent,
            capture=capture,
        )
        self.assertEqual(helper.run(authority.ticket), "not_saved")
        effects.execute.assert_not_called()
        capture.assert_not_called()
        writer.write.assert_not_called()
        self.browser.request.assert_not_called()

    def test_session_change_after_capture_prevents_vault_write(self) -> None:
        authority = Authority(self.browser, ORIGIN, "save", "first")
        authority.bind_attempt(ATTEMPT)
        writer = Mock()
        effects = Mock()

        def capture(_grant: Grant) -> Login:
            self.browser.request.return_value = [
                200,
                json.dumps({"user": "other-account", "attempt": ATTEMPT}),
            ]
            return Login(USER, SECRET, authenticated=True)

        def execute(**kwargs: object) -> str:
            binding = cast(Binding, kwargs["binding"])
            payload = cast(bytes, kwargs["payload"])
            approve = cast(Callable[[Binding, str], bool], kwargs["approve"])
            submit = cast(Callable[[Binding, bytes], None], kwargs["submit"])
            digest = hashlib.sha256(payload).hexdigest()
            self.assertTrue(approve(binding, digest))
            submit(binding, payload)
            return "confirmed"

        effects.execute.side_effect = execute
        helper = Autosave(
            effects,
            authority=authority,
            writer=writer,
            consent=authority.consent,
            capture=capture,
        )
        self.assertEqual(helper.run(authority.ticket), "unknown")
        effects.execute.assert_called_once()
        writer.write.assert_not_called()

    def test_old_session_wrong_account_and_ambiguous_response_are_denied(self) -> None:
        for status, body in (
            (200, json.dumps({"user": USER, "attempt": "b" * 48})),
            (200, json.dumps({"user": "other-account", "attempt": ATTEMPT})),
            (401, json.dumps({"user": USER, "attempt": ATTEMPT})),
            (200, '{"attempt":"' + ATTEMPT + '","user":"other","user":"' + USER + '"}'),
        ):
            with self.subTest(status=status, body=body):
                capture = LoginCapture(self.browser, self.grant, True)
                capture.submit("failed")
                self.browser.request.return_value = [status, body]
                with self.assertRaises((RuntimeError, ValueError)):
                    capture.take(self.grant)
                with self.assertRaises(RuntimeError):
                    capture.take(self.grant)

    def test_changed_grant_frame_and_origin_are_denied(self) -> None:
        grant = self.grant
        for selected, frame in (
            (replace(grant, deadline=grant.deadline - 1), self.frame),
            (grant, {**self.frame, "id": "other"}),
            (grant, {**self.frame, "securityOrigin": "https://other.invalid"}),
            (grant, {**self.frame, "url": "https://other.invalid/private"}),
        ):
            self.browser.observe_frame.return_value = self.frame
            capture = LoginCapture(self.browser, grant, True)
            capture.submit("private")
            self.browser.observe_frame.return_value = frame
            with self.assertRaises(RuntimeError):
                capture.take(selected)
        self.browser.request.assert_not_called()
