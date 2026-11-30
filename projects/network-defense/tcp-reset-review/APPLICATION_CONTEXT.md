# Review saved application claims beside recorded resets

Repeated reset-state counts do not explain why connections ended. This separate
workflow retains the complete original reset review and joins a bounded, separately
pinned set of supplied application claims. It never changes, suppresses or resolves
the reset findings. Nothing contacts an application, captures packets or changes a firewall.

From the repository root with Python 3.11 or newer on POSIX:

```bash
python -m lab run tcp-reset-context
```

No packages or services are needed. Expect `tcp_reset_context_exercise_passed`,
one finding, two matched finding connections, one missing context and zero findings
suppressed. The fixture supplies one intentional-close and one upstream-failure
claim. A third context row concerns a connection outside the selected reset finding.
These are original synthetic claims, not measured application behavior.

## Retain and reproduce the fixture report

These hashes select the bundled local fixtures only. Operational pins must come
from an independently trusted review process, not from hashing an untrusted download.

```bash
reset_context_parent=$(mktemp -d)
reset_source=projects/network-defense/tcp-reset-review/examples/connections.jsonl
reset_context=projects/network-defense/tcp-reset-review/examples/application-context.json
reset_source_pin=$(sha256sum "$reset_source" | cut -d ' ' -f 1)
reset_context_pin=$(sha256sum "$reset_context" | cut -d ' ' -f 1)
python projects/network-defense/tcp-reset-review/application_context.py review \
  "$reset_source" "$reset_context" --scope synthetic --min-resets 3 --window-seconds 60 \
  --context-skew-seconds 2 --expected-source-sha256 "$reset_source_pin" \
  --expected-context-sha256 "$reset_context_pin" --output "$reset_context_parent/review.json"
reset_report_pin=$(sha256sum "$reset_context_parent/review.json" | cut -d ' ' -f 1)
python projects/network-defense/tcp-reset-review/application_context.py verify \
  "$reset_source" "$reset_context" "$reset_context_parent/review.json" \
  --scope synthetic --min-resets 3 --window-seconds 60 --context-skew-seconds 2 \
  --expected-source-sha256 "$reset_source_pin" --expected-context-sha256 "$reset_context_pin" \
  --expected-report-sha256 "$reset_report_pin"
```

Expect `tcp_reset_context_created`, then `tcp_reset_context_reproduced`. Summaries
omit addresses, connection IDs, raw application claims and paths. The full private
report contains them. It includes the unchanged `reset_review`, context-annotated
`findings`, matched/missing counts, context rows outside selected findings and
outcome-claim counts. Keep both originals and all three selected pins separately.
The result is unsigned current-model consistency, not a self-contained archive.

## Context contract

The JSON object has exactly integer `schema_version: 1`, matching `scope` and
`records`. Scope is `synthetic`, `owned` or `authorized`, as in the source review.
Each context record has exactly:

```json
{"uid":"Cfixture1","observed_ts":1793235600,"outcome":"intentional_close"}
```

Every UID must be unique in the context and select an existing TCP connection in
the original batch. Outcomes are only `intentional_close`, `upstream_failure` or
`unknown`. A UID association is a supplied correlation claim; application logs
do not necessarily contain Zeek UIDs. Establish that mapping independently.
No free-form evidence text or automatic application-log correlation is inferred.

Timestamps use the source validator's exact integer-microsecond subset. Absolute
distance from the selected connection timestamp must be at most the independently
chosen `context_skew_seconds` (integer zero to 300). The boundary is inclusive.
This checks claimed time proximity, not clock synchronization, causality or a trusted
collection time. Unknown UIDs, non-TCP selections, duplicate keys/UIDs, unsupported
outcomes, blank/malformed inputs and out-of-window claims reject the entire review.
An explicitly empty records list is allowed and leaves every selected reset unmatched.

Each finding connection keeps its original Zeek line, UID and line digest, plus
either null context or a zero-based original context-array index, claimed outcome,
normalized observation epoch and exact absolute skew. Reordered context arrays
retain that original lineage. An explicit `unknown` is supplied context; null means
no context was supplied for that connection. Neither is a benign or malicious verdict.
Context outside the strongest selected reset windows remains counted separately.

## Limits and trust boundaries

All source/context pins precede their parsing. Verification checks its report pin
first and regenerates every field from both original files and external scope/rule/
skew requirements. A re-pinned edited report still fails complete replay. Existing
single-source reset grouping, strongest-window selection and state semantics remain
unchanged. Original LF/CRLF line hashes and ignored source bytes remain bound.

Limits: source 8 MiB, context 2 MiB, up to 10,000 context rows and report 24 MiB.
Readers use bounded regular POSIX no-follow files. Publication creates a mode-0600
report through a fsynced temporary file and non-replacing link, preserving existing
destinations. Ordinary failures clean staging; publication errors can leave a completed
destination. Use trusted private parents/cooperative writers. There is no protection
against a malicious concurrent writer or power-loss durability guarantee.

Application authenticity, UID association and reset cause remain explicitly false.
Intentional-close or failure labels do not explain a recorded reset automatically,
make a service healthy or establish that a finding is resolved. Collection completeness,
source truth, sensor quality, incident attribution and live traffic validation remain
outside this workflow. Prepared with assistant support and inert synthetic metadata.

Tests: `python -m unittest discover -s projects/network-defense/tcp-reset-review/tests`.
Next: define independently sourced sensor-quality evidence without turning missing
telemetry into a benign interpretation.
