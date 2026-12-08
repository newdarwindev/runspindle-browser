# Live synthetic Browser acceptance (#93)

Run the implemented account/readback slice against a real, pre-provisioned
OpenBao executable and Chromium in a disposable, unprivileged network
namespace with loopback only. The test site and identities are synthetic:

```sh
python3 -B tools/live_gateway_acceptance.py --bao /path/to/verified/bao \
  --certutil /path/to/verified/certutil
```

Dependency hashes are checked before any runtime launch; the isolated
launcher rechecks pins and verifies the normal and optimized Python receipts.
It does not install packages or use live accounts. See
[account E2E](account-e2e.md) for the pinned versions, TLS, run ownership,
credential-store and fixture lifecycle. The qualified account tests cover
register, login, consented saving, a new browser context and exact action
readback from a separate client against the fixture site. Failure and no
consent must leave the fixture vault unwritten. The JSON report distinguishes
missing or mismatched dependencies, failed execution, and actual passing
readback, without exporting credentials or input.

The top-level check runs the pinned PinchTab, KasmVNC, and linked headed probes after
the OpenBao account slice. Supply all four native arguments from a clean,
reviewed Browser checkout:

```sh
python3 -B tools/live_gateway_acceptance.py \
  --bao /path/to/verified/bao \
  --certutil /srv/builds/runspindle-quality/native-browser-20261207/nss-tools/usr/bin/certutil \
  --pinchtab /srv/builds/runspindle-quality/native-browser-20261207/pinchtab-a62662027f23 \
  --kasm-package /srv/builds/runspindle-quality/native-browser-20261207/kasmvnc-1.5.2/kasmvncserver_kali_kali-rolling_1.5.2_amd64.deb \
  --xkasmvnc /srv/builds/runspindle-quality/native-browser-20261207/kasmvnc-1.5.2/extracted/usr/bin/Xkasmvnc \
  --evidence-root /srv/builds/runspindle-quality/native-browser-20261207/evidence
```

The versioned report carries each passing sublane's exact receipt path and
digest and the common clean source head. The account and native probes use
separate isolated network namespaces and synthetic authorities; the linked
native probe places PinchTab and KasmVNC on one display, while the account
slice uses Chromium DevTools. The command still exits 78 after all four pass
because production authentication, active viewer handback and CI admission
have not been qualified. Partial native arguments
fail closed in the report. No loopback full-gateway coverage is claimed.
The existing synthetic control tests do not speak to a real viewer:

```sh
python3 -m unittest discover -s tests -p test_passive_control_status.py
python3 -m unittest discover -s tests -p test_control_reconciliation.py
```

The remaining production lane needs a captured browser observation matching the active
account and origin; the independent fixture ledger confirms the exact
submission; the passive viewer cannot affect a browser-observed input
counter; after timeout and a gateway restart, old commands remain fenced
until an authenticated current-epoch handback; and all owned listeners and
guest resources are gone. A process health check or a synthetic lease test
cannot satisfy those assertions.

## PinchTab native transport slice

`browser_runtime.pinchtab_native.PinchTabNative` now implements the selected
PinchTab HTTP routes at a preselected loopback endpoint. A
`PinchTabServerBinding` verifies the pinned executable SHA-256, process start
time, network namespace, server command and ownership of the exact loopback
listener before and after each HTTP request. It requires an exact
running instance/profile/tab binding and an injected trusted input scope held
across read-before, one action, and read-after. It limits responses and time,
allows one click shape, and never follows a redirect or retries an uncertain
action. The source contract was reviewed against upstream PinchTab commit
`a62662027f233444c579c29fbe42ad90df0d5bc7`, especially
`internal/bridge/action_request.go`, `internal/handlers/action_execution.go`,
`internal/orchestrator/handlers_instances.go` and
`docs/guides/multi-instance.md`. The adapter checks the resolved-tab snapshot
header, binds the trusted page origin, rejects popup switches, and retries
only transient read-only navigation observations under the input scope,
including PinchTab's short-lived snapshot HTTP 500 after CDP context loss.
It never retries the action POST.

One local native transport probe uses PinchTab built from that source commit
with Go 1.26.11 (binary SHA-256
`9e11d16cb43c9ee52dd496529f96f745ab585fb43d8962aa54af2c938fbfd842`),
the pinned Chromium and certutil, and bubblewrap's loopback-only PID/network
namespace. The source-only wrapper requires a clean exact Browser head and
stores its receipt and process logs on `/srv/builds`. It launches a synthetic
HTTPS site, one PinchTab profile/instance/tab, clicks one button, then checks
a confirmation URL and a separate fixture ledger count of one:

```sh
python3 -B tools/run_isolated_pinchtab_native.py \
  --pinchtab /srv/builds/runspindle-quality/native-browser-20261207/pinchtab-a62662027f23 \
  --certutil /srv/builds/runspindle-quality/native-browser-20261207/nss-tools/usr/bin/certutil \
  --evidence-root /srv/builds/runspindle-quality/native-browser-20261207/evidence \
  --expected-head "$(git rev-parse HEAD)"
```

The probe holds a synthetic durable `LeaseStore.native_input_scope` across
the real action and independent fixture-ledger readback. The same live server
rejects an expired input ticket before any HTTP request. The probe then stops
and restarts PinchTab, reopens the same SQLite lease, and observes a different
process generation. The old input ticket is denied before any
PinchTab HTTP request. The old transport binding also refuses the restarted
server before an HTTP connection. Both server logs, the lease database, and the receipt
are retained. The authority remains a test fixture: it supplies process-backed
observations but is not the production authenticated host authority.
The live entrypoint does not yet compose all components.
The trusted composition root must still bind the Target origin, native
instance lifecycle and authenticated lease guard. A returned PinchTab
snapshot hash alone is not a target-site effect proof. A native transport
receipt does not qualify production timeout/handback, CI admission or
production authority.

`browser_runtime.kasmvnc_native.KasmVNCPassive` implements a minimal RFB 3.8
VNC-auth client for KasmVNC's optional traditional loopback port. It requires
an injected authenticated passive scope and a `KasmServerBinding` for the
dedicated server. The binding checks the pinned executable SHA-256, process
start time, required input-disabled flags, network namespace, and ownership
of the exact loopback listener before and after each RFB read. It rejects no-auth negotiation and
can read one bounded raw framebuffer update. The scope covers authentication,
frame read and socket closure. The adapter sends shared viewer initialization
and frame requests, never keyboard, pointer, clipboard or resize messages.
Synthetic RFB protocol tests cover that wire behavior.

The pinned upstream KasmVNC 1.5.2 release `b3ab9ac88e5283e986c65236cf0ed7462ec1505e`
exposed a server-side rights hazard in native conformance: `SSecurityVncAuth.cxx`
assigns `AccessView` for the second password, but `SConnection.cxx` comments out
the call applying those rights. With `-disableBasicAuth`, a client using that
password moved the X pointer. The dedicated server must instead be launched
with `-noWebsocket -disableBasicAuth -localhost -AcceptPointerEvents=0
-AcceptKeyEvents=0 -AcceptCutText=0 -AcceptSetDesktopSize=0` and only the
traditional loopback RFB port. A native probe confirmed a frame could be read
while neither VNC password could move the X pointer under these flags; the
same pinned executable accepted a pointer event without the flags. The
trusted launcher must still verify independent input readback and teardown.
Process binding does not prove a site effect or replace production admission.

The versioned loopback probe can be run from a clean exact Browser head with:

```sh
python3 -B tools/run_isolated_kasmvnc_native.py \
  --package /srv/builds/runspindle-quality/native-browser-20261207/kasmvnc-1.5.2/kasmvncserver_kali_kali-rolling_1.5.2_amd64.deb \
  --xkasmvnc /srv/builds/runspindle-quality/native-browser-20261207/kasmvnc-1.5.2/extracted/usr/bin/Xkasmvnc \
  --evidence-root /srv/builds/runspindle-quality/native-browser-20261207/evidence \
  --expected-head "$(git rev-parse HEAD)"
```

It pins the release package SHA-256 `f57bba80fe7f0ca95e598c395a6a5292d16e04be1e09949410415492ead62fba`
and extracted executable SHA-256 `7d93f67719dfc74c50627730ccc5c1cd4d13bf562532e2d470c3d7ef0e358e44`.
The observer counts zero X mouse and keyboard events from both VNC passwords
under the disabled-input flags and positive mouse and keyboard events from a
local X client. Each run
retains its receipt, server log, event log, and wrapper log on `/srv/builds`.

## Linked headed native source probe

`tools/run_isolated_linked_native.py` launches the pinned KasmVNC X server and
a headed PinchTab Chromium instance on the same isolated display. Its synthetic
HTTPS site makes one button submission; a separate ledger reports exactly one,
the selected PinchTab tab reaches the confirmation URL, and KasmVNC's passive
frame changes after the authorized action. Both VNC passwords send attempted
pointer and key events before the action; the X event observer on the active
Chromium window and pointer
position remain unchanged and the site ledger remains zero. A local X positive
control then moves the pointer, and a new frame is captured just
before the authorized action. A durable synthetic input scope stays held
through the PinchTab action, independent HTTPS ledger
readback, and KasmVNC frame confirmation, so a transfer cannot interleave
between these observations. The same lease denies input after expiry. The
linked probe then performs a synthetic
agent-to-human takeover and times out a synthetic human-to-agent handback
after the durable pending epoch is written. Reopening the lease leaves the
handback pending, denies both old human and new agent native input before
HTTP, and leaves the fixture ledger unchanged. While that handback is pending,
an authenticated `native_passive_scope` admits one KasmVNC frame read without
restoring input authority; its frame digest is recorded in the v3 receipt.
Both VNC passwords still
cannot move the X pointer. After a PinchTab server restart the pending
epoch remains recorded and the stale native input ticket is denied. The old
transport binding rejects the new listener before an HTTP connection. The
wrapper verifies the exact clean source head, all executable pins, the versioned
receipt, server exits, site-thread shutdown and retained logs:

```sh
python3 -B tools/run_isolated_linked_native.py \
  --pinchtab /srv/builds/runspindle-quality/native-browser-20261207/pinchtab-a62662027f23 \
  --package /srv/builds/runspindle-quality/native-browser-20261207/kasmvnc-1.5.2/kasmvncserver_kali_kali-rolling_1.5.2_amd64.deb \
  --xkasmvnc /srv/builds/runspindle-quality/native-browser-20261207/kasmvnc-1.5.2/extracted/usr/bin/Xkasmvnc \
  --certutil /srv/builds/runspindle-quality/native-browser-20261207/nss-tools/usr/bin/certutil \
  --evidence-root /srv/builds/runspindle-quality/native-browser-20261207/evidence \
  --expected-head "$(git rev-parse HEAD)"
```

The linked probe supplies its own synthetic authority. Its timed-out handback
proves durable denial in this test, not successful handback. It does not
authenticate a production principal or prove active human viewer input closure.
Its frame digest and fixture ledger are two independent observations, but the
probe does not establish a general production input counter. The live gateway
still needs a trusted launcher, authenticated authority, exact process/display
ownership, active viewer handback and CI admission. This probe starts no guest.

The durable `LeaseStore.native_input_scope` and `native_passive_scope` bind
these transports to exact authenticated tickets on this host. Synthetic tests
confirm pending transfers, expiry and a store restart deny old native input;
an in-flight input scope blocks a concurrent transfer. No full KasmVNC
production acceptance is claimed.

This separately runnable entrypoint does not change the Actions gate,
approve public workloads, or grant production authority.

## Alternate certutil pin for the disposable Linux test

The original pin remains accepted. The additional amd64 executable was extracted
without installation from Debian snapshot’s
[libnss3-tools 2:3.129-1](https://snapshot.debian.org/file/e3f722fb82e0e9a9f2770702f2060477adaf29f0)
(archive SHA-256 `ee4f6c0d27f9d7d462eb571b2bb407e55c47665455c2791a54ecaed21714f309`).
The binary hash is pinned in the launcher. Pass it explicitly with
`--certutil`; host system packages and trust stores are untouched. A Strix
loopback fixture verified account registration, fresh-context login and
independent action readback with this dependency in both Python modes. This
does not qualify the native PinchTab/KasmVNC gateway.
