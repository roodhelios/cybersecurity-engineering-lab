# Create and reproduce a saved-log review from the root

Use Python 3.11+ on POSIX, from this checkout. No packages, account, sensor or
`PYTHONPATH` setting are needed. `lab telemetry` reads one explicitly selected local
file, delegates to the existing project reviewer and publishes a complete private
report. It never executes commands or code from the input.

## Try the synthetic JSONL fixture

```bash
review_dir=$(mktemp -d)
input_file=projects/detection-engineering/event-normalizer/tests/fixtures/repeated_attempts.jsonl
input_pin=$(python -c 'import hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' "$input_file")
python -m lab telemetry create "$input_file" --input-format jsonl --scope synthetic \
  --expected-input-sha256 "$input_pin" --output "$review_dir/review.json"
```

Expect `status: telemetry_review_created`, `input_format: jsonl`, `events_read: 4`
and `finding_count: 1`, plus input/report digests and false values for
`source_authenticated` and `sensor_execution_verified`. Stdout contains no source
paths, addresses or connection IDs. The output is a new mode-0600 JSON file.

Retain the returned report digest after reviewing the output, then reproduce it:

```bash
python -m lab telemetry verify "$input_file" "$review_dir/review.json" \
  --input-format jsonl --scope synthetic --expected-input-sha256 "$input_pin" \
  --expected-report-sha256 REVIEWED_REPORT_SHA256
```

Replace the placeholder with the separately retained digest. Expect
`telemetry_review_reproduced` and the same four events/one finding. Verification
writes nothing. For real evidence, select input and report pins independently of
an untrusted sender's adjacent files or self-reported hashes. Computing a local
fixture digest above is convenient byte selection, not source authentication.
Keep the report and originals outside Git because findings contain operational data.

## Select the original format explicitly

| Format | Saved input | Existing report contract |
| --- | --- | --- |
| `jsonl` | Supported Suricata EVE / Zeek JSON Lines, including mixed input | `original-jsonl-correlation-review` |
| `zeek-text` | Supported Zeek text `conn.log` subset | `original-zeek-connection-review` |

For text input, use the same create/verify commands with `--input-format zeek-text`
and the text fixture at
`projects/detection-engineering/event-normalizer/tests/fixtures/repeated_attempts.log`.
Select that file's own pin and a new report path. Expect four events and one finding.
Both formats detect gzip by bytes, so filename suffixes do not select compression.
Choose `owned` or `authorized` for your actual permitted evidence; the scope is a
caller statement, not proof of authorization or collection.

The root command preserves the exact JSON report bytes produced by each project's
create command. Reports can be verified across the root and detailed project
interfaces. Existing JSONL and Zeek text report layouts stay distinct; choosing the
wrong format or scope rejects. JSONL line references identify decompressed physical
lines. Zeek text references keep both converted event positions and original text
line numbers. See [original JSONL review](../projects/detection-engineering/event-normalizer/README.md#hand-off-an-exact-saved-json-lines-file)
and [original Zeek text review](../projects/detection-engineering/event-normalizer/docs/ORIGINAL_ZEEK_REVIEW.md)
for detector semantics, evidence tracing and the supported subset.

## Trace a finding to one private original line

Use the same independently retained input/report pins and selected scope. For the
JSONL fixture above, the first finding cites original decompressed lines 1 to 4:

```bash
python -m lab telemetry trace "$input_file" "$review_dir/review.json" \
  --input-format jsonl --scope synthetic --expected-input-sha256 "$input_pin" \
  --expected-report-sha256 REVIEWED_REPORT_SHA256 --line 1 \
  --output "$review_dir/line-1.jsonl"
```

Expect `telemetry_finding_line_traced`, `input_format: jsonl`, `line_number: 1`,
input/report/line digests and false source/sensor verification flags. The new
mode-0600 output contains exactly that original UTF-8 line and its line ending.
Stdout contains no raw line, address, connection ID or path.

For a Zeek text report, select `--input-format zeek-text` and its own input/report
pins. Use `--line 8` for the text fixture, with a new TSV output path. Its finding
cites `original_line_number` values 8 to 11. Converted event `line_number` values
1 to 4 refer to intermediate normalized positions and reject as original lines.
Gzip traces the decompressed line and still requires the exact compressed input pin.

The complete report must reproduce before extraction. Uncited lines, repinned
edited evidence and wrong input/report pins reject without creating output.
Existing destinations and both inputs are preserved. Trace output can contain
operational data and additional original columns outside normalized fields. Keep
it private, outside Git, and share only with an authorized recipient. Digests can
link records across reports. Neither a trace nor its digest authenticates the source.

## Failure behavior and limits

Both input formats require an explicit input SHA-256 at the root. Verification and tracing
also require a report pin; both pins precede parsing/replay. Complete report
comparison rejects removed findings/references or changed metadata even after the
edited report is repinned. Repacking gzip changes the original-byte identity and
cannot reproduce an old report merely by updating the input pin.

Original bytes, expanded input and reports are bounded to 16 MiB under these
existing review profiles. Parser line/schema/event bounds still apply. This root
command does not expose the legacy normalization CLI's larger-budget option.
Malformed tails, invalid/truncated gzip, wrong pins, symlinks and nonregular inputs
reject. Existing outputs, including symlinks, are never replaced. Publication waits
for complete review; errors return 2 with a fixed diagnostic and no success JSON.
Successful create/reproduction returns 0, including a legitimate zero-event or
no-finding report. That is not a clean-host or safe-network verdict.

Relative input/output paths use the caller's working directory; only adapter code
is selected from fixed checkout paths. Trust that checkout, runtime, parent
directories and cooperative writers. Reads are not live collection, and publication
is not a power-loss/concurrent-writer guarantee. Pins and current-model replay do
not establish source truth, capture coverage, malicious activity or historical
model execution. No normalization or correlation rule changed for this interface.
Prepared with Codex assistance and synthetic local fixtures.

## List valid original references before tracing

You do not need to open the full operational report to select a line:

```bash
python -m lab telemetry references "$input_file" "$review_dir/review.json" \
  --input-format jsonl --scope synthetic --expected-input-sha256 "$input_pin" \
  --expected-report-sha256 REVIEWED_REPORT_SHA256 --output "$review_dir/references.json"
```

Use the independently retained report digest. Expect `telemetry_references_created`,
one finding and four references. The new mode-0600 JSON lists one-based finding and
reference indices, `original_line` and `event_position`, plus the input/report pins.
For this JSONL fixture both positions are 1 to 4. With `zeek-text` and its own
original/report pins, original lines are 8 to 11 and converted event positions are
1 to 4. Pass `original_line` to `trace --line`, never the converted position.

The whole report must reproduce before listing. Edited or omitted references reject
even if repinned. No raw event, address, connection ID, source path or rule text is
exported. Empty findings produce an empty reference list, not a safety verdict.
The listing remains private because counts, line positions and digests are linkable.
It does not authenticate sources or establish current sensor execution. Existing
outputs are preserved. Prepared with Codex assistance and synthetic fixtures.
