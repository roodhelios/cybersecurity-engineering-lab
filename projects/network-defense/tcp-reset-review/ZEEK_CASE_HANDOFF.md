# Hand off one original Zeek text case

The original-text case keeps application and capture evidence beside the saved
Zeek connection log, but replay normally needs four files. A handoff carries the
original connection bytes (including gzip if supplied), the application JSON,
the loss JSONL and the complete original-text case report. The receiver can replay
the case with one file, its independent SHA-256 and their selected review settings.

Run from the repository root on POSIX with Python 3.11 or newer:

```bash
python -S -m lab run tcp-reset-text-handoff
```

The exercise creates a private handoff, removes the four temporary inputs, then
replays and exports the minimized table from the handoff. Selected output:

```json
{
  "status": "zeek_case_handoff_exercise_passed",
  "compression": "gzip",
  "member_count": 4,
  "finding_count": 1,
  "original_evidence_references": 3,
  "row_count": 3,
  "traced_original_zeek_line": 11,
  "missing_application_connections": 1,
  "separate_inputs_removed": true
}
```

## Create and receive a handoff

First [retain an original-text case](ZEEK_TEXT_CASE.md#retain-and-reproduce-a-case).
Use pins selected through a trusted path. The sender's command checks the exact
originals and report, then reproduces the report before creating the handoff.

```bash
python projects/network-defense/tcp-reset-review/zeek_case_handoff.py create \
  conn.log.gz application-context.json capture-loss.jsonl /private/case.json \
  --expected-source-sha256 "$SOURCE_SHA256" --expected-context-sha256 "$CONTEXT_SHA256" \
  --expected-loss-sha256 "$LOSS_SHA256" --expected-report-sha256 "$REPORT_SHA256" \
  --scope authorized --peer reviewed-worker --min-resets 3 --window-seconds 60 \
  --context-skew-seconds 2 --output /private/review.tcp-case
```

Keep the resulting digest through a separate trusted channel. A receiver selects
the intended scope, peer, threshold, window and skew independently of the file:

```bash
python projects/network-defense/tcp-reset-review/zeek_case_handoff.py verify \
  /private/review.tcp-case --expected-handoff-sha256 "$HANDOFF_SHA256" \
  --scope authorized --peer reviewed-worker --min-resets 3 --window-seconds 60 \
  --context-skew-seconds 2
```

Expect `zeek_case_handoff_reproduced` and summary counts. Verification reads the
four bounded members directly without extracting files. The binary format uses
the bytes `ZEEKCASE` and version byte 1, four unsigned big-endian 32-bit lengths,
then the four original byte strings in the order above. It carries no paths or
executable model. An empty loss member preserves the native no-measurement case.
Changed review settings or incompatible current code can prevent replay.

A handoff is private mode 0600 and cannot replace an existing path. It is neither
encrypted nor signed. It contains addresses, connection IDs and supplied claims,
so keep it outside Git and transfer it only through an approved private channel.
Do not use a digest derived from the received file as independent evidence. A match
shows consistency with the selected handoff and current model; it does not establish
sensor identity, collection completeness or reset cause. No network traffic is sent.

## Export the minimized CSV directly

Recipients can create a sortable table from the exact same handoff and settings.
The command reproduces the full case before publishing any output; it does not
extract separate input files.

```bash
python projects/network-defense/tcp-reset-review/zeek_case_handoff.py table \
  /private/review.tcp-case --expected-handoff-sha256 "$HANDOFF_SHA256" \
  --scope authorized --peer reviewed-worker --min-resets 3 --window-seconds 60 \
  --context-skew-seconds 2 --output /private/review.csv
```

Expect `zeek_case_handoff_table_created`, a row count and the CSV digest. The
existing table format keeps the original Zeek line, derived connection line,
application reference and measurement reference. A missing context remains
an explicit state. Addresses and connection IDs are omitted. The mode 0600
destination must be new, and the handoff remains unchanged. A mismatched pin
or non-reproducible case produces no CSV. The table is still private evidence;
keep it outside Git.

## Trace one table row to its original data

Use the value in the exported CSV's `original_zeek_line` column, not the
spreadsheet row number or the derived connection number:

```bash
python projects/network-defense/tcp-reset-review/zeek_case_handoff.py trace \
  /private/review.tcp-case --expected-handoff-sha256 "$HANDOFF_SHA256" \
  --scope authorized --peer reviewed-worker --min-resets 3 --window-seconds 60 \
  --context-skew-seconds 2 --original-line 11 --output /private/selected-line.tsv
```

The command reproduces the complete case under the selected settings, checks
that the line belongs to a reproduced finding, and verifies the extracted
row digest. It writes only that row, with no CR/LF terminator, to a new mode
0600 file. It does not extract the other members. Line numbering includes
headers and uses expanded text for gzip. The bundled demo traces line 11.
A line that is not part of a reproduced finding produces no file.

Stdout returns `zeek_case_handoff_line_traced`, the line number and digests,
without printing the TSV. The row can contain identifiers and addresses;
treat it as private evidence and keep it out of Git. This matches exact
saved bytes and current analysis, without authenticating a sensor.
