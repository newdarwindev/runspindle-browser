#!/usr/bin/env python3
"""Report unresolved acceptance prerequisites and fail closed."""

import json
import sys

EX_BLOCKED = 78

# These are explicit acceptance obligations, not runtime discovery. The
# presence of a binary, mock, or unit test cannot satisfy a product obligation.
GATEWAY_BLOCKERS = (
    (
        "pinned_dependency_stack",
        "Provision an approved disposable host with reviewed OpenBao, PinchTab and KasmVNC pins.",
    ),
    (
        "scoped_credential_path",
        "Exercise the real OpenBao resolver with a synthetic account and verify scope and revocation.",
    ),
    (
        "same_browser_handoff",
        "Bind PinchTab and KasmVNC to one browser and verify old input and streams are revoked.",
    ),
    (
        "independent_effect_readback",
        "Verify the authorized effect on a synthetic site across disconnect and restart.",
    ),
    (
        "lifecycle_and_teardown",
        "Verify startup, cancellation and disposal of the browser, viewer and dependency processes.",
    ),
)


def main(argv: list[str]) -> int:
    gate = argv[0] if len(argv) == 1 and argv[0] == "gateway-test" else "unknown"
    blockers = (
        [
            {"id": name, "status": "not_run", "next_step": step}
            for name, step in GATEWAY_BLOCKERS
        ]
        if gate == "gateway-test"
        else [{"id": "unsupported_gate", "status": "not_run"}]
    )
    print(
        json.dumps(
            {
                "blockers": blockers,
                "evidence_class": "prerequisite_report",
                "gate": gate,
                "product_acceptance": "not_run",
                "reason": "Implementation, qualified local capacity and acceptance evidence are not yet available.",
                "status": "blocked",
            },
            sort_keys=True,
        )
    )
    return EX_BLOCKED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
