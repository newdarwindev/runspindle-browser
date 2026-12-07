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

The top-level check exits 78 even if the account slice passes. This is
intentional: the account slice uses Chromium DevTools, not PinchTab, and
does not exercise KasmVNC. No loopback full-gateway coverage is claimed.
The existing synthetic control tests do not speak to a real viewer:

```sh
python3 -m unittest discover -s tests -p test_passive_control_status.py
python3 -m unittest discover -s tests -p test_control_reconciliation.py
```

The full lane needs reviewed upstream pins and real native adapters. Its
next assertions are: a captured browser observation matches the active
account and origin; the independent fixture ledger confirms the exact
submission; the passive viewer cannot affect a browser-observed input
counter; after timeout and a gateway restart, old commands remain fenced
until an authenticated current-epoch handback; and all owned listeners and
guest resources are gone. A process health check or a synthetic lease test
cannot satisfy those assertions.

## PinchTab native transport slice

`browser_runtime.pinchtab_native.PinchTabNative` now implements the selected
PinchTab HTTP routes at a preselected loopback endpoint. It requires an exact
running instance/profile/tab binding and an injected trusted input scope held
across read-before, one action, and read-after. It limits responses and time,
allows one click shape, and never follows a redirect or retries an uncertain
action. The source contract was reviewed against upstream PinchTab commit
`a62662027f233444c579c29fbe42ad90df0d5bc7`, especially
`internal/bridge/action_request.go`, `internal/handlers/action_execution.go`,
`internal/orchestrator/handlers_instances.go` and
`docs/guides/multi-instance.md`. The adapter checks the resolved-tab snapshot
header, binds the trusted page origin, rejects popup switches, and retries
only a transient read-only navigation mismatch under the input scope.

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

This probe uses a synthetic input scope to isolate native transport and
independent site readback. The durable lease is tested separately against a
local HTTP fixture; the live entrypoint does not yet compose all components.
The trusted composition root must still bind the Target origin, native
instance lifecycle and authenticated lease guard. A returned PinchTab
snapshot hash alone is not a target-site effect proof. A native transport
receipt does not qualify KasmVNC, passive rights, timeout/restart handback,
CI admission or production authority.

`browser_runtime.kasmvnc_native.KasmVNCPassive` implements a minimal RFB 3.8
VNC-auth client for KasmVNC's optional traditional loopback port. It requires
an injected authenticated passive scope, rejects no-auth negotiation, and can
read one bounded raw framebuffer update. The scope covers authentication,
frame read and socket closure. It sends shared viewer initialization and
frame requests, never keyboard, pointer, clipboard or resize messages. The
upstream KasmVNC checkout at `5b6da414e393e66a02233c18922195f183d36568`
has distinct server-side read-only password rights (`AccessView` only in
`common/rfb/SSecurityVncAuth.cxx`) and documents `-noWebsocket` in
`unix/xserver/hw/vnc/Xvnc.man`. Synthetic RFB protocol tests cover the native
wire handshake, raw frame and no-input behavior of this adapter. They do not
establish that a supplied password has read-only server rights or that a frame
proves a site effect.

The durable `LeaseStore.native_input_scope` and `native_passive_scope` bind
these transports to exact authenticated tickets on this host. Synthetic tests
confirm pending transfers, expiry and a store restart deny old native input;
an in-flight input scope blocks a concurrent transfer. The live gateway still
needs a pinned KasmVNC executable, server-side passive-rights verification,
active viewer input closure on handback, timeout/restart fencing across the
actual processes, and independent browser input-counter readback. No KasmVNC
acceptance is claimed.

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
