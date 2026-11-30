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
