#!/usr/bin/env python3
"""Dependency-free structural checks. Passing is not product acceptance."""

import hashlib
import json
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parents[1]
required = [
    "README.md",
    "AGENTS.md",
    "component.json",
    "specs/README.md",
    "provenance.json",
    "STATUS.json",
]
for name in required:
    assert (root / name).is_file(), f"Missing {name}"
c = json.loads((root / "component.json").read_text())
s = json.loads((root / "STATUS.json").read_text())
assert c["stage"] == "scaffold"
assert s["implementation"] == "not_implemented"
assert s["live_acceptance"] == "not_run"
p = json.loads((root / "provenance.json").read_text())
for item in p["sources"]:
    assert re.fullmatch(r"SRC-[0-9]{3}", item["source_id"])
    assert item["status"] in [
        "adapted_spec",
        "adapted_document",
        "pending_review",
        "reference_only",
    ]
for path in (root / ".github/workflows").glob("*.yml"):
    text = path.read_text()
    lanes = re.findall(r"^\s*runs-on:\s*(.+)$", text, re.MULTILINE)
    allowed_lanes = {
        "[self-hosted, linux, x64, runspindle-isolated, strix]",
        "[self-hosted, linux, ARM64, runspindle-isolated, macbook]",
        "[self-hosted, macOS, ARM64, runspindle-isolated, macbook]",
    }
    direct_validation = (
        path.name == "validation.yml"
        and hashlib.sha256(path.read_bytes()).hexdigest()
        == "721c9ed67aa7682f5b49842aa8812e8dc1d511015d9cf7d674fd37241b05ffb1"
    )
    direct_strix_lane = (
        path.name == "browser-ci.yml"
        and hashlib.sha256(path.read_bytes()).hexdigest()
        == "f2118edc1d8f4461e93b6c2feda0aad931b4a16952b06ec650f2907eecd41f22"
    )
    direct_gateway_lane = (
        path.name == "gateway-test.yml"
        and hashlib.sha256(path.read_bytes()).hexdigest()
        == "674376042dc28a063ffb3fd3e3b1def348df48d3e647f171280850f40fde7f44"
    )
    assert lanes and (
        direct_validation
        or direct_strix_lane
        or direct_gateway_lane
        or all(lane in allowed_lanes for lane in lanes)
    ), path
    assert "pull_request_target:" not in text and "pull_request:" not in text, path
    assert "persist-credentials: false" in text, path
    assert "contents: read" in text, path
    for action in re.findall(r"uses:\s*([^\s]+)", text):
        assert re.fullmatch(r"[A-Za-z0-9_./-]+@[0-9a-f]{40}", action), (path, action)
    assert (
        "ubuntu-latest" not in text
        and "macos-latest" not in text
        and "windows-latest" not in text
    ), path
subprocess.run([sys.executable, str(root / "tools/check_references.py")], check=True)
subprocess.run([sys.executable, str(root / "tools/check_artifacts.py")], check=True)
print(
    json.dumps(
        {
            "status": "passed",
            "evidence_class": "scaffold_structure",
            "repository": c["repository"],
            "product_acceptance": "not_run",
        },
        sort_keys=True,
    )
)
