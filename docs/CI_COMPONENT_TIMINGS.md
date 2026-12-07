# Browser component timing and cache boundary

[Validation run 46002069555](https://github.com/newdarwindev/runspindle-browser/actions/runs/46002069555)
spent 297 seconds in the component partition and three seconds installing the
locked wheel dependencies from the prepared image. These are historical
GitHub step times, not a benchmark of this change. The component now reports
wall and child CPU seconds for each measured declared check, using only the
check identifier and bounded numeric fields. It does not store subprocess logs
or change the receipt or required checks.

A local CPython 3.12 profile of the baseline suite found that child processes
(34.7 cumulative seconds) and SQLite execution (11.8 cumulative seconds) were
more substantial costs than the wheel install. Large cases cover fresh-process
crashes around filesystem sync and rename, not repeated install work. This
sample used a non-lane environment and had one pre-existing SQLite-toolchain
qualification failure and ten skips; it is not exact-lane or speedup evidence.

The prepared hash-locked wheel directory remains the only offline source for
this job. Do not restore a virtualenv, interpreter bytecode, database, process
state, outcomes, or receipts from a different run. Before adding any new
cross-run cache, measure same-lane end-to-end cold and warm samples including
population and restore. Allow only an approved read-only seed scoped to the
repository, seed schema, guest image and tool closure, Python implementation
and ABI, OS and architecture, and dependency lock digest. Revalidate actual
artifact digests, treat missing or untrusted data as a miss, and run the full
checks from the current source in either case. This change introduces no shared
write path and makes no runtime savings claim.

## Two-worker suite candidate

[Exact-main component job 146073838489](https://github.com/newdarwindev/runspindle-browser/actions/runs/47646914575/job/146073838489)
recorded 193.325 s wall and 36.493 s child CPU for the Python tests; the four
other component checks took under 0.18 s combined. On a separate local macOS
CPython 3.14.10 sample, serial discovery with duration reporting ran 671 tests
(10 skipped) in 56.114 s. The same suite with two isolated module workers ran
671 tests (10 skipped) in 31.085 s. The slow cases exercised real fresh-process
filesystem faults and lock contention; they were not removed, shortened, or
cached. These are local wall times, not a predicted or verified Strix gain.

The runner derives the complete expected inventory using standard unittest
discovery, then checks that each module completed exactly its expected count.
A failed module, skipped module, missing/duplicate inventory, or timeout still
fails the suite. The global check timeout, partition coverage, check ID, and
required gate stay the same. The runner implementation follows the bounded
parallel test runner already in use in Runspindle Refinery (d3799c2). Validate
on the same sealed Strix image before claiming a CI improvement; compare test
and skip counts, job wall time, guest limits and teardown. Do not compare the
macOS samples to the Strix job as a before/after pair.
