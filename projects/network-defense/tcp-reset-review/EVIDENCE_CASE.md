# Combined TCP reset evidence case

Review saved application and capture-loss claims together without manually aligning
two independently generated reports. This standard-library Python workflow runs
both native reviewers against the same exact connection bytes, scope and reset
thresholds. It retains their complete reports and adds one joint row per selected
finding connection, with original line, UID, application context and measurement
reference. It was added with assistant support and uses no live sensor or traffic.

## Review finding connections in a private table

The separate CSV command reproduces the complete retained case against all three
originals and independently selected settings before exporting one row per finding
connection. From the repository root, first try:

```sh
python projects/network-defense/tcp-reset-review/evidence_case_table.py demo
```

Expect `tcp_reset_case_table_exercise_passed`, one finding, three rows and one
missing application row. The temporary CSV retains connection lines 1, 3 and 5,
context record indexes 1, 0 and empty, and measurement lines 1, 2 and empty.
Context indexes are zero-based array positions. Source and measurement lines are
one-based physical JSONL lines. Missing application evidence has an explicit
`application_state: missing`; missing measurements retain `no_measurement_supplied`.
No missing evidence is converted into a benign outcome.

After retaining a case with the commands below, export its reviewed table:

```sh
python projects/network-defense/tcp-reset-review/evidence_case_table.py create \
  /private/connections.jsonl /private/application-context.json /private/capture-loss.jsonl \
  /private/case.json --expected-source-sha256 "$SOURCE_SHA256" \
  --expected-context-sha256 "$CONTEXT_SHA256" --expected-loss-sha256 "$LOSS_SHA256" \
  --expected-report-sha256 "$CASE_SHA256" --scope owned --peer fixture-worker \
  --min-resets 3 --window-seconds 60 --context-skew-seconds 2 \
  --output /private/new-case-table.csv
```

Use your separately reviewed scope, peer, thresholds and original/case pins. For
recipient replay, replace `create` with `verify`, replace `--output` with `--table`,
and add `--expected-table-sha256 "$TABLE_SHA256"` from the independently retained
creation summary. Replay regenerates the entire CSV from a fully reproduced case;
repinning edited table bytes is insufficient.

The fixed seven-column CSV omits UIDs, addresses, peer labels and raw original
content. Display values come only from verified integer references, fixed missing
states and allowlisted native outcome/signal labels, not arbitrary spreadsheet
formulas. With zero findings the CSV contains its header only, and the summary
reports zero rows. That is not a safe verdict. The table is bounded to 4 MiB,
published exclusively as mode 0600, and read with the existing no-follow bounded
reader. Inputs remain unchanged. Use private trusted ancestors and cooperative
writers; reports remain unsigned and current-model only. This does not establish
capture authenticity, clock alignment, sensor association or reset cause, and it
performs no network or remediation action. Prepared with assistant support.

## Temporary synthetic exercise

From the repository root:

```sh
python -m lab run tcp-reset-case
```

Expect `tcp_reset_evidence_case_exercise_passed`, one finding, three finding
connections, two matched application contexts and one missing application context.
Capture signals are one each of `gap_or_loss_reported`, `no_ack_signal` and
`no_measurement_supplied`. No findings are suppressed. No files are retained.

## Retain and reproduce your selected originals

Use POSIX and Python 3.11 or newer. Keep all real evidence outside Git. Independently
record the SHA-256 of each selected original, then supply explicit review settings:

```sh
python projects/network-defense/tcp-reset-review/evidence_case.py review \
  /private/conn.jsonl /private/application.json /private/capture-loss.jsonl \
  --expected-source-sha256 "$CONNECTION_SHA256" \
  --expected-context-sha256 "$APPLICATION_SHA256" \
  --expected-loss-sha256 "$LOSS_SHA256" --scope authorized --peer reviewed-worker \
  --min-resets 3 --window-seconds 60 --context-skew-seconds 2 \
  --output /private/new-case.json
```

Creation publishes a complete new mode-0600 report and prints minimized counts and
its exact-byte digest. It preserves existing destinations. To reproduce, replace
`review` with `verify`, add `/private/new-case.json` after the three original paths,
replace `--output` with `--expected-report-sha256 "$CASE_SHA256"`, and keep the same
independently reviewed settings. Complete report equality is checked after rerunning
both reviewers. Repinning an edited report does not make it reproduce.

The reader rejects final symlinks, nonregular files and oversized inputs. Native
limits and strict input contracts remain those in the
[application guide](APPLICATION_CONTEXT.md) and [capture guide](CAPTURE_QUALITY.md).
The combined report is limited to 64 MiB. All originals are read once into bounded
byte snapshots. No original is modified. A failed publication can leave a completed
destination; inspect it privately before retrying.

## Interpretation

The common source and settings prevent accidental mixing of unrelated reset
reviews. Joint rows are a navigation aid, not independent corroboration. UID and
peer associations, clock alignment, capture completeness and application outcomes
remain supplied claims. Missing context is not a benign verdict. No finding is
resolved, suppressed or attributed to an application or attacker. Retained reports
contain addresses and UIDs and remain private. Historical model replay and source
authentication are not implemented.

Next useful work: bind independently reviewed peer-to-connection and clock evidence
while keeping association uncertainty visible.
