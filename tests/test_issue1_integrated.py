"""Issue #1 all-synthetic composition; no upstream browser or viewer claim."""

import http.client
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from browser_runtime.control_leases import (
    ControlStatus,
    FenceReceipt,
    Guard,
    LeaseStore,
    PassiveStatus,
    Transfer,
)
from browser_runtime.effects import Denied as ControlDenied
from browser_runtime.guarded_effects import GuardedJournal
from browser_testing.http_effect_site import HTTPAdapter, LocalSite
from browser_testing.vault import (
    Denied as VaultDenied,
)
from browser_testing.vault import (
    Entry,
    FakeVault,
    Observation,
    Scope,
    ScriptedObservations,
    Secret,
    resolve_and_inject,
)
from tests.test_control_leases import AGENT, HUMAN, ControlFixture, target
from tests.test_guarded_effects import PAYLOAD

CANARY = "SYNTHETIC-ISSUE1-PRIVATE-CANARY"
REFERENCE = "SYNTHETIC-ISSUE1-HANDLE"
ORIGIN = "https://example.invalid"


class SiteObservations:
    """Scripted logical origins, sampled only while the owned loopback site lives."""

    def __init__(self, site: LocalSite, values: list[Observation | None]) -> None:
        self.site = site
        self.script = ScriptedObservations(values)
        self.visits = 0

    def __call__(self) -> Observation | None:
        connection = http.client.HTTPConnection("127.0.0.1", self.site.port, timeout=1)
        try:
            connection.request("GET", "/browser-fixture")
            response = connection.getresponse()
            if response.status != 200 or b"Owned synthetic" not in response.read():
                return None
        finally:
            connection.close()
        self.visits += 1
        return self.script()


class FakeViewer:
    """Passive and interactive fixture capabilities with separate effect spies."""

    def __init__(
        self, fixture: ControlFixture, store: LeaseStore, journal: GuardedJournal
    ) -> None:
        self.fixture, self.store, self.journal = fixture, store, journal
        self.passive_reads = self.interactive_attempts = self.close_attempts = 0
        self.inputs_open = False
        self._fence = fixture.fence

    def passive(self) -> ControlStatus:
        self.fixture.grant = PassiveStatus(target(1, "observe"), 20.0)
        self.passive_reads += 1
        return self.store.status("admitted")

    def interactive(self, epoch: int) -> str:
        self.fixture.input(HUMAN, epoch)
        self.interactive_attempts += 1
        result = self.journal.dispatch("admitted", PAYLOAD)
        self.inputs_open = True
        return result

    def close_with_lost_reply(self, transfer: Transfer, guard: Guard) -> FenceReceipt:
        self.close_attempts += 1
        self.inputs_open = False
        self._fence(transfer, guard)
        raise TimeoutError(CANARY)


class IntegratedIssue1Tests(unittest.TestCase):
    def test_navigation_viewer_handoff_and_pending_close_share_one_site(self) -> None:
        with ExitStack() as cleanup:
            root = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
            fixture = ControlFixture(root)
            store = fixture.store()
            cleanup.callback(store.close)
            site = LocalSite(root / "site.sqlite")
            cleanup.enter_context(site)
            journal = store.journal(root / "effects.sqlite", HTTPAdapter(site.port))
            cleanup.callback(journal.close)
            viewer = FakeViewer(fixture, store, journal)
            fixture.transition("initialize", None, AGENT, 0)
            self.assertEqual(store.transfer("admitted"), "active")

            scope = Scope("principal", "account", ORIGIN, ORIGIN, "fill", "session", 1)
            vault = FakeVault(lambda: 10)
            vault.put(REFERENCE, Entry(scope, Secret(CANARY, 1), 20))
            injected: list[Secret] = []

            def resolve(values: list[Observation | None]) -> str:
                observations = SiteObservations(site, values)
                try:
                    return resolve_and_inject(
                        scope,
                        REFERENCE,
                        observations,
                        vault,
                        injected.append,
                        lambda: 10,
                    )
                finally:
                    self.assertEqual(observations.visits, observations.script.calls)

            self.assertEqual(resolve([Observation(scope, 10)] * 2), "injected")
            self.assertEqual(len(injected), 1)
            reads = len(vault.audit)
            for changed in (
                replace(scope, top_origin="https://redirect.invalid"),
                replace(scope, account="other"),
            ):
                with self.assertRaises(VaultDenied):
                    resolve([Observation(changed, 10)])
            self.assertEqual(len(vault.audit), reads)
            with self.assertRaises(VaultDenied):
                resolve(
                    [
                        Observation(scope, 10),
                        Observation(
                            replace(scope, frame_origin="https://frame.invalid"), 10
                        ),
                    ]
                )
            self.assertEqual(len(injected), 1)

            self.assertEqual(viewer.passive().holder, AGENT)
            with self.assertRaises(ControlDenied):
                journal.dispatch("admitted", PAYLOAD)
            self.assertEqual(site.submissions, 0)

            fixture.transition("takeover", AGENT, HUMAN, 1)
            self.assertEqual(store.transfer("admitted"), "active")
            fixture.input(AGENT, 1)
            with self.assertRaises(ControlDenied):
                journal.dispatch("admitted", PAYLOAD)
            self.assertEqual(viewer.interactive(2), "unknown")
            self.assertEqual((site.submissions, site.ledger.effects()), (1, 1))

            handback = fixture.transition("handback", HUMAN, AGENT, 2)
            with patch.object(fixture, "fence", viewer.close_with_lost_reply):
                with self.assertRaises(ControlDenied) as error:
                    store.transfer("admitted")
            self.assertNotIn(CANARY, str(error.exception))
            self.assertEqual(
                (
                    viewer.passive_reads,
                    viewer.interactive_attempts,
                    viewer.close_attempts,
                ),
                (1, 1, 1),
            )
            self.assertFalse(viewer.inputs_open)
            journal.close()
            store.close()

            code = """import sys
from pathlib import Path
from browser_runtime.effects import Denied
from browser_testing.http_effect_site import HTTPAdapter
from tests.test_control_leases import AGENT,HUMAN,ControlFixture
root=Path(sys.argv[1]); f=ControlFixture(root); s=f.store()
j=s.journal(root/'effects.sqlite',HTTPAdapter(int(sys.argv[2])))
try:
 for holder,epoch in ((AGENT,3),(HUMAN,2)):
  f.input(holder,epoch)
  try: j.dispatch('admitted',b'invented-action')
  except Denied: print('fenced')
  else: raise RuntimeError('forbidden command accepted')
finally: j.close(); s.close()
"""
            result = subprocess.run(
                [sys.executable, "-B", "-c", code, str(root), str(site.port)],
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            self.assertEqual(result.stdout.splitlines(), ["fenced", "fenced"])
            reopened = fixture.store()
            cleanup.callback(reopened.close)
            fixture.grant = handback
            self.assertEqual(reopened.transfer("admitted"), "unknown")
            self.assertEqual((site.submissions, site.ledger.effects()), (1, 1))
            self.assertEqual(fixture.fences(), 3)
            for path in (
                root / "leases.sqlite",
                root / "effects.sqlite",
                root / "site.sqlite",
            ):
                self.assertNotIn(CANARY.encode(), path.read_bytes())


if __name__ == "__main__":
    unittest.main()
