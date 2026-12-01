# Independent Browser reference review

The protected Browser revision was `bd41b3849be0fde81d2d34586c7ba8ca5a13f974`.
Its reviewed source chooses a dependency-free static architecture map. The
composition document at `9506cbccd0a0d5d889ba8fbfc8c7d089e2ed6681` matches
the page hash in the earlier mirror comparison. The independent check binds the
exact editable reference, canonical page and umbrella page separately.
[Source disposition](../../product/browser-source-review.md) · [Earlier mirror and keyboard comparison](../mirror-comparison-evidence.json)

| Source section | Correspondence in the reference |
| --- | --- |
| Overview and commitments | The opening account/controller statement and seven component roles identify the authorization, session binding and handoff responsibilities. |
| Proposed integrations and the system map | The ownership list and the relationship section describe the seven component boundaries and the order of scoped references. The canonical page also names six proposed integrations and gives five relationships. |
| Transfer stages | The relationship text explains the fence between agent actions and human control. The canonical document supplies the full staged transfer narrative. |
| Evidence and gaps | The capability section labels synthetic local checks, unsupported capabilities and uncertain outcomes. The composition footer and status copy have a separate source disposition. |
| Retained interactions | Named links and skip targets remain keyboard accessible. The source chose a fully visible list with no expand, hover-reveal or script-only selection state. |

A bounded offline run on Chrome 158.0.8127.38 reproduced all nine original
reference and canonical PNGs byte for byte. The original reference capture
used Chrome 157.0.8103.78. A separate rerun of the mirror comparison rendered
the canonical and umbrella architecture at 320, 390, 768 and 1440 CSS px.
All four same-content pairs had equal PNG bytes, DOM results and keyboard
observations. Its color-only defect changed the pixels. The missing-label
mutation in the reference capture also failed as expected. Both independent
replays elected only the newer Chrome version in disposable copies of the
existing drivers. [Original reference and canonical evidence](../generated/evidence.json)

## Native zoom and long labels

Two independent executions produced six byte-identical PNGs and the same JSON
observations. Chrome reported native zoom 2 and DPR 2 at window widths 640
and 1440, yielding 320 and 720 CSS px. The test appends an invented long
label to the existing component heading in memory. The text stayed inside
the card in each of the six cases, with zero horizontal page overflow.
The narrow reference used five lines and the narrow canonical and umbrella
cards used seven. The wide equivalents used four and three lines. The
sampled heading contrast ratios were 13.34 and 12.08 respectively.
[Cases, focused links, font observations and exact PNG digests](generated/observations.json)

The page JavaScript setting was disabled. The browser permitted only each
page's selected local document and blocked other resource requests. No
secondary resources were requested. Each readable architecture remained in
the DOM; the three pages have no external diagram image, script or stylesheet.
Tab focused the named skip link and Enter moved to its target. The original
mirror review covers the canonical System map link and its destination.
The captioned 200% captures can be inspected independently.
[Reference](generated/reference-640-zoom-long.png) · [Canonical](generated/canonical-640-zoom-long.png) · [Umbrella](generated/umbrella-640-zoom-long.png)

The independent review found the long labels and adjacent copy readable at
both widths. The source-derived architecture comparisons use exact PNG byte
equality. The original seven-role reference and the five-relationship canonical
map have deliberately different content and geometry. No owner-approved
cross-design tolerance is recorded. Independent physical-keyboard and
assistive-technology operator review and owner baseline disposition remain
open. These captures cover static documents. Actual runtime integration
remains untested. [Recorded review states](../README.md)

## Reproduce the six new cases

Use the recorded macOS, Chrome, Node and font digests and a prepared copy of
Playwright 1.58.2. Supply a clean composition checkout holding the cited
revision. The following invocation uses a new output directory. It creates
and removes disposable browser profiles and writes captures under that
directory. Remove the output and temporary mirror file after comparing them.
[Toolchain](toolchain.json) · [Bounded review driver](zoom-review.cjs)

```sh
git -C "$COMPOSITION" show 9506cbccd0a0d5d889ba8fbfc8c7d089e2ed6681:docs/marketing/browser.html > "$SCRATCH/umbrella.html"
node docs/visual/independent/zoom-review.cjs "$CHROME" "$PLAYWRIGHT" "$SCRATCH/umbrella.html" "$SCRATCH/review"
diff -rq docs/visual/independent/generated "$SCRATCH/review"
```

The static quality gate also needs the Node dependencies pinned in
`tools/quality-node/package-lock.json`. The lock matches the existing
[Runspindle quality tool pins](https://github.com/newdarwindev/runspindle-tether/blob/7eecb33b2642b7c5d38b99d385afe1f09b2d4ed6/tools/quality-node/package-lock.json).
From the repository root, populate the directory from a prepared npm cache
with `npm ci --offline --ignore-scripts --prefix tools/quality-node` before
running `python3 tools/static_quality.py` with the pinned Python tools installed.
