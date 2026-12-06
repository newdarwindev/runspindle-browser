# Browser gateway acceptance

The existing gateway workflow deliberately exits 78. The job reports a
prerequisite checklist; it does not start a gateway or run product tests.
Ordinary CI and the partial developer lane are separate evidence. See the
[dependency suite](ephemeral-dependency-suite.md) for what the existing lane
actually exercises.

The first useful integration slice is an approved disposable Linux target with
exact reviewed upstream binaries. Use synthetic account material and a local
site. Bind the action adapter and viewer to the same browser identity; make
control transfer observable through an independent fence and check that the old
holder can no longer send input. Exercise an authorized local effect and verify
its result through a fresh client. Repeat across a disconnect and restart.
Verify teardown separately from whether the effect happened.

The real PinchTab and KasmVNC adapters and their common browser binding are
still missing. Neither binary presence nor the existing mock peer proves input
or stream revocation. A guarded default-branch test must remain blocked until
the required product implementation, environment and evidence are available.

## Verify reviewed inputs before wiring the integrated scenario

From a trusted shell in the approved isolated environment, run:

```sh
python3 -B tools/gateway_preflight.py \
  --reviewed-pins /path/to/reviewed-pin-map.json \
  --candidate-paths /path/to/local-artifact-map.json
```

Each JSON file is a flat map with exactly these keys: `openbao`, `chromium`,
`pinchtab`, `kasmvnc`, `pinchtab_adapter`, `kasmvnc_adapter`.
The first map must come from an independently reviewed build or provenance
record and contain six distinct lowercase SHA-256 digests. Never derive these
expected values from the unverified candidate files. The second map contains
absolute paths to the actual executable or adapter artifact (not a wrapper or
symlink). Use immutable approved files; this verifier neither confers authority
nor gives a later launcher a race-free guarantee for a mutable path.

Exit 0 means the six local byte identities match reviewed inputs, nothing else.
Exit 2 means preflight is blocked. Neither result launches software, verifies the
adapter protocol, proves a same-browser session or changes the gateway's
exit-78 product gate. No reviewed full-stack pin map is included yet because
the real PinchTab and KasmVNC bindings have not landed.
