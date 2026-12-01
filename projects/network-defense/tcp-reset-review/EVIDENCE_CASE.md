# Combined TCP reset evidence case

Review saved application and capture-loss claims together without manually aligning
two independently generated reports. This standard-library Python workflow runs
both native reviewers against the same exact connection bytes, scope and reset
thresholds. It retains their complete reports and adds one joint row per selected
finding connection, with original line, UID, application context and measurement
reference. It was added with assistant support and uses no live sensor or traffic.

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
