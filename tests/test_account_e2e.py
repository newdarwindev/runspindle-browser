"""Opt-in real Chromium/OpenBao; external authority/state remain synthetic fixtures."""

import contextlib
import hashlib
import json
import os
import time
import unittest
from collections.abc import Callable, Iterator
from dataclasses import replace
from pathlib import Path

from browser_runtime.autosave import Autosave, Writer
from browser_runtime.credentials import (
    AdapterSet,
    Fence,
    Grant,
    Observation,
    Resolver,
    Target,
)
from browser_runtime.effects import Binding, Outcome, Readback
from browser_runtime.openbao import Mapping, Response, Vault
from browser_testing.account_e2e import (
    TOKEN,
    AccountBrowser,
    AccountSite,
    LoginCapture,
    OpenBaoFixture,
    identity,
    qualify,
)

USER = "synthetic-account"
PASSWORD = "SYNTHETIC_E2E_CANARY_6b2579"


class ExternalOperations:
    """The test owner's operation state, not Browser-managed persistence.

    This is in-memory only; full E2E does not qualify durable owner integration.
    """

    def __init__(self) -> None:
        self.rows: dict[str, tuple[tuple[Binding, str, str], Outcome]] = {}

    def execute(
        self,
        *,
        binding: Binding,
        payload: bytes,
        target_digest: str,
        approve: Callable[[Binding, str], bool],
        submit: Callable[[Binding, bytes], None],
        observe: Callable[[Binding, str], Readback],
        reconcile_only: bool,
    ) -> Outcome:
        digest = hashlib.sha256(payload).hexdigest()
        if not approve(binding, digest):
            raise ValueError("denied")
        key = binding.operation
        identity = (binding, digest, target_digest)
        if key in self.rows:
            if self.rows[key][0] != identity:
                raise ValueError("conflict")
        elif reconcile_only:
            raise ValueError("missing")
        else:
            self.rows[key] = (identity, "unknown")
            try:
                submit(binding, payload)
            except Exception:
                pass
        observed = observe(binding, digest)
        self.rows[key] = (identity, observed.outcome)
        return observed.outcome


class Authority:
    """Single-thread test admission; NOT a production Host/Core authority."""

    def __init__(
        self,
        browser: AccountBrowser,
        origin: str,
        operation: str,
        session: str,
        *,
        require_attempt: bool = True,
    ) -> None:
        self.browser = browser
        frame = browser.observe_frame()
        self.target = Target(
            Binding("fixture", USER, session, "tab", "login", 1, operation, 1, origin),
            session,
            frame["id"],
            origin,
        )
        self.grant = Grant(self.target, "account-password", time.monotonic() + 30)
        self.ticket = object()
        self.allowed = True
        self.active = False
        self.opted_in = True
        self.expected = 0
        self.require_attempt = require_attempt
        self.expected_attempt: str | None = None

    def bind_attempt(self, attempt: str | None) -> None:
        if self.expected_attempt is not None or not isinstance(attempt, str):
            raise ValueError("login attempt unavailable")
        self.expected_attempt = attempt

    @contextlib.contextmanager
    def acquire(self) -> Iterator["Authority"]:
        self.active = True
        try:
            yield self
        finally:
            self.active = False

    def admit(self, ticket: object) -> Grant | None:
        return self.grant if ticket is self.ticket and self.active else None

    def observe(self) -> Observation:
        frame = self.browser.observe_frame()
        origin = frame["securityOrigin"]
        return Observation(
            replace(
                self.target,
                frame=frame["id"],
                frame_origin=origin,
                binding=replace(self.target.binding, origin=origin),
            ),
            time.monotonic(),
        )

    def current(self, grant: Grant) -> bool:
        if not (self.active and self.allowed and grant == self.grant):
            return False
        if not self.require_attempt:
            return grant.target.binding.operation == "reuse"
        attempt = self.expected_attempt
        if attempt is None:
            return False
        try:
            if not self._frame_in_scope(grant):
                return False
            observed = identity(self.browser)
            return self._frame_in_scope(grant) and observed == (
                grant.target.binding.account,
                attempt,
            )
        except (RuntimeError, ValueError):
            return False

    def _frame_in_scope(self, grant: Grant) -> bool:
        frame = self.browser.observe_frame()
        origin = grant.target.frame_origin
        return (
            frame.get("id") == grant.target.frame
            and frame.get("securityOrigin") == origin
            and type(frame.get("url")) is str
            and frame["url"].startswith(origin + "/")
        )

    def consent(self, grant: Grant) -> int | None:
        return (
            self.expected
            if self.require_attempt and self.opted_in and self.current(grant)
            else None
        )


@unittest.skipUnless(
    os.environ.get("RUNSPINDLE_ACCOUNT_E2E") == "1",
    "isolated account E2E opt-in required",
)
class AccountE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.bao_binary = Path(os.environ.get("RUNSPINDLE_BAO_BINARY", "/missing/bao"))
        self.chromium = Path(
            os.environ.get("RUNSPINDLE_CHROMIUM_BINARY", "/usr/lib/chromium/chromium")
        )
        qualify(self.bao_binary, self.chromium)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.bao = self.stack.enter_context(OpenBaoFixture(self.bao_binary))
        self.site = self.stack.enter_context(
            AccountSite(
                self.bao.home / "vault-cert.pem", self.bao.home / "vault-key.pem"
            )
        )
        self.mapping = Mapping(
            "fixture",
            USER,
            self.site.origin,
            self.site.origin,
            "account-password",
            "secret",
            ("accounts", "synthetic"),
            "password",
        )
        self.posts = 0
        self.reads = 0
        self.lose_response = False
        self.transport = self.bao.transport()
        self.operations = ExternalOperations()

    def write_transport(
        self,
        method: str,
        path: str,
        token: str,
        timeout: float,
        body: bytes | None = None,
    ) -> Response:
        if method == "POST":
            self.posts += 1
        else:
            self.reads += 1
        result = self.transport.request(method, path, token, timeout, body)
        if method == "POST" and self.lose_response:
            raise TimeoutError("synthetic lost acknowledgment")
        return result

    def vault(self, authority: Authority) -> Vault:
        def read(path: str, token: str, timeout: float) -> Response:
            self.reads += 1
            return self.transport(path, token, timeout)

        return Vault(
            (self.mapping,),
            transport=read,
            token=lambda: TOKEN,
            authorize=authority.current,
        )

    def browser(self) -> AccountBrowser:
        return AccountBrowser(self.chromium, self.bao.ca)

    def register(self, browser: AccountBrowser) -> None:
        browser.navigate(self.site.origin + "/register", "register")
        browser.fill(USER, PASSWORD)
        browser.submit("login")

    def save(self, authority: Authority, capture: LoginCapture) -> str:
        helper = Autosave(
            self.operations,
            authority=authority,
            writer=Writer(self.vault(authority), self.write_transport),
            consent=authority.consent,
            capture=capture.take,
            max_age=2,
        )
        try:
            return helper.run(authority.ticket)
        finally:
            capture.discard()

    def test_register_login_save_clean_context_relogin_and_action(self) -> None:
        with self.browser() as first:
            self.register(first)
            authority = Authority(first, self.site.origin, "save", "first")
            capture = LoginCapture(
                authority.browser, authority.grant, authority.opted_in
            )
            first.fill(USER, PASSWORD)
            attempt = capture.submit("private")
            authority.bind_attempt(attempt)
            self.assertEqual(identity(first), (USER, attempt))
            self.lose_response = True
            self.assertEqual(self.save(authority, capture), "saved")
            self.assertEqual(self.posts, 1)
            self.assertNotIn(PASSWORD, repr(self.operations.rows))
        # The entire first profile is gone; no checkpoint or shared cookie state.
        with self.browser() as second:
            second.navigate(self.site.origin + "/private", "denied")
            second.navigate(self.site.origin + "/login", "login")
            self.assertEqual(
                second.evaluate("document.querySelector('[name=password]').value"), ""
            )
            authority = Authority(
                second, self.site.origin, "reuse", "second", require_attempt=False
            )
            vault = self.vault(authority)

            class Helper:
                def inject(inner, handle: object, grant: Grant, fence: Fence) -> bool:
                    def sink(secret: str) -> bool:
                        if not fence.current(grant):
                            return False
                        observed = fence.observe()
                        if observed is None or observed.target != grant.target:
                            return False
                        second.fill(USER, secret)
                        return True

                    return vault.consume(handle, grant, sink)

            resolver = Resolver(
                AdapterSet("a" * 64, authority, vault, Helper()),
                expected_digest="a" * 64,
                max_age=2,
            )
            self.assertEqual(resolver.resolve_and_inject(authority.ticket), "injected")
            second.submit("private")
            self.assertEqual(identity(second)[0], USER)

            # The site must require a separate decision for this exact action.
            operation = "fixture-action"
            denied = second.request("/action", {"operation": operation})
            self.assertEqual(denied[0], 403)
            with self.site.action_lock:
                self.assertEqual(self.site.actions, {})
                self.assertEqual(self.site.action_effects, 0)
            before = second.request("/readback?operation=" + operation)
            self.assertEqual(before[0], 200)
            self.assertIs(json.loads(before[1])["confirmed"], False)

            self.site.approve_action(USER, operation)
            other = second.request("/action", {"operation": operation + "-other"})
            self.assertEqual(other[0], 403)
            with self.site.action_lock:
                self.assertEqual(self.site.actions, {})
                self.assertEqual(self.site.action_effects, 0)
            result = second.request("/action", {"operation": operation})
            self.assertEqual(result[0], 200)
            readback = second.request("/readback?operation=" + operation)
            self.assertEqual(readback[0], 200)
            self.assertIs(json.loads(readback[1])["confirmed"], True)
            with self.site.action_lock:
                self.assertEqual(self.site.actions, {operation: USER})
                self.assertIsNone(self.site.approved_action)
                self.assertEqual(self.site.action_effects, 1)
            replay = second.request("/action", {"operation": operation})
            self.assertEqual(replay[0], 403)
            after = second.request("/readback?operation=" + operation)
            self.assertEqual(after[0], 200)
            self.assertIs(json.loads(after[1])["confirmed"], True)
            with self.site.action_lock:
                self.assertEqual(self.site.action_effects, 1)
            self.assertEqual(self.site.login_attempts, 2)
            self.assertEqual(self.posts, 1)

    def test_no_opt_in_and_failed_login_leave_vault_unwritten(self) -> None:
        with self.browser() as browser:
            self.register(browser)
            authority = Authority(browser, self.site.origin, "no-opt-in", "first")
            authority.opted_in = False
            capture = LoginCapture(
                authority.browser, authority.grant, authority.opted_in
            )
            browser.fill(USER, PASSWORD)
            self.assertIsNone(capture.submit("private"))
            prior = identity(browser)
            self.assertEqual(prior[0], USER)
            self.assertEqual(self.save(authority, capture), "not_saved")
            self.assertEqual((self.posts, self.reads), (0, 0))
            browser.navigate(self.site.origin + "/login", "login")
            retry = Authority(browser, self.site.origin, "failed-retry", "first")
            capture = LoginCapture(retry.browser, retry.grant, retry.opted_in)
            browser.fill(USER, "SYNTHETIC_WRONG_PASSWORD")
            attempt = capture.submit("failed")
            retry.bind_attempt(attempt)
            if attempt is None:
                self.fail("no failed attempt was captured")
            self.assertNotEqual(attempt, prior[1])
            self.assertEqual(identity(browser), prior)
            self.assertEqual(self.site.login_attempts, 2)
            self.assertEqual(self.save(retry, capture), "not_saved")
            self.assertEqual((self.posts, self.reads), (0, 0))
            self.assertEqual(self.operations.rows, {})
            replay = browser.request(
                "/login", {"username": USER, "password": PASSWORD, "attempt": attempt}
            )
            self.assertEqual(replay[0], 400)
            self.assertEqual(identity(browser), prior)
            self.assertEqual(self.site.login_attempts, 2)
