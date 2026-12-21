# Security Event Normalizer

A dependency-free Python module that converts selected Suricata EVE and Zeek JSON records into one typed representation.

## Supported input

- Suricata EVE records containing `timestamp` and `event_type`
- Zeek JSON records containing numeric `ts` and Zeek connection fields

The parser intentionally rejects unknown shapes instead of silently guessing. Original records are retained in the normalized object for later evidence and troubleshooting.

## Import a Zeek text connection log

For a complete private review from the original plain/gzip file, start with
[the one-workflow command](#review-an-original-text-log-in-one-workflow). The
two-step importer below remains available for callers that need converted JSONL.

Zeek commonly writes tab-separated logs with `#separator`, `#fields`, and `#types`
headers. A text `conn.log` cannot be passed directly to the JSON parser. From this
project directory, convert the included synthetic log first:

```bash
PYTHONPATH=src python -m event_normalizer.zeek_tsv tests/fixtures/repeated_attempts.log \
  > /tmp/zeek-review.jsonl
PYTHONPATH=src python -m event_normalizer.correlation_cli /tmp/zeek-review.jsonl --include-evidence
```

Expect four imported events and one medium-confidence T1046 candidate. No Zeek
process, packet capture, or network request runs. Choose a fresh private output path;
shell redirection can overwrite existing files. Retain the text log as well as the
converted file. Evidence references identify converted JSONL lines; each converted
record also includes `_zeek_tsv_line` pointing to its original text-log line. Report
digests cover converted records, not the original text-log bytes.

This is a connection subset importer, not a lossless general Zeek reader. It requires
`#path conn`, tab separation, and matching field/type headers for `ts`, `uid`,
`id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `conn_state`, and `history`.
Columns may be reordered; extra columns are deliberately discarded. Selected text
fields support printable ASCII and hexadecimal `\xHH` escapes. Unset state/history
become null, not inferred connection attempts. Addresses, ports, and finite timestamps
are validated. Other log types, repeated schemas, and concatenated rotated logs fail.
A valid header-only log imports zero records; a close header is optional for active
saved logs, but records after it fail.

The whole import is bounded to 16 Mi characters, 20,000 lines, 10,000 events, 1 Mi
characters per line, and 256 characters per selected value. Malformed tails and
unsupported input exit 2 without emitting partial JSONL. This does not establish
source authenticity or live Zeek integration. Header and type conventions follow
the [official Zeek log-format documentation](https://docs.zeek.org/en/current/tutorial/logs.html),
checked October 19, 2026.

## Normalize JSON Lines

Run the module directly with a file:

```bash
PYTHONPATH=src python -m event_normalizer tests/fixtures/mixed_events.jsonl
```

Write normalized records to another file:

```bash
PYTHONPATH=src python -m event_normalizer input.jsonl --output normalized.jsonl
```

Standard input and output are used when paths are omitted, so the command can also
participate in a pipeline:

```bash
cat input.jsonl | PYTHONPATH=src python -m event_normalizer > normalized.jsonl
```

Empty lines are ignored. Processing stops at the first malformed or unsupported
record with a source name and line number on standard error. Each physical line,
including whitespace and its newline, is limited to 1 Mi characters. Nonfinite JSON
values, excessive JSON nesting and invalid UTF-8 fail with exit 2.

When using `--output PATH`, the command writes a mode-0600 temporary file beside
the destination. Only a complete validated result replaces the destination with
`os.replace`. A malformed tail, read error, flush error or failed replacement keeps
the prior output intact and removes the attempt's temporary file. A new destination
does not appear on those failures. An empty valid input publishes an empty file.
Output leaf symlinks and special files reject; input/output aliases, including
hardlinks, reject. Parent directories must already exist and be trusted. A successful
replacement creates a new inode with private permissions rather than retaining the
old file's mode, ownership metadata or hardlink identity.

For example, after retaining a complete review, this supplied invalid fixture fails
without replacing it:

```bash
PYTHONPATH=src python -m event_normalizer tests/fixtures/mixed_events.jsonl \
  --output /private/normalized.jsonl
PYTHONPATH=src python -m event_normalizer tests/fixtures/invalid_events.jsonl \
  --output /private/normalized.jsonl
```

The second command exits 2 at line 2. The first command's complete bytes remain.
Prepared with Codex assistance; regression tests also exercise native module entry,
Unicode/size/nesting failures, hardlink and symlink rejection, simulated flush and
rename failures, and interruption cleanup.

Standard output and the `normalize_jsonl` stream API remain streaming: a late error
leaves their successfully written prefix. Shell redirection is performed by the
shell and does not acquire the file-publication guarantee. Use `--output` when a
consumer must see only a complete result. Work is incremental with a per-line bound,
not a total event count, disk quota, CPU deadline or high-volume performance claim.
Publication assumes cooperative writers and trusted ancestors. File flushing and
same-directory replacement do not promise power-loss durability, same-user isolation,
concurrent-writer fencing or cleanup after uncatchable process termination.

## Read saved gzip JSON Lines

The normalization, correlation and correlation-reproduction file commands accept
plain or gzip-compressed UTF-8 JSONL. They detect the gzip magic bytes on the same
open file; the filename extension does not select the format. Text standard input
and the Python stream APIs remain text-only. Output is uncompressed, and gzip
support does not make a native Zeek tab-separated log into JSONL.

From this project directory, use an existing owned, synthetic or authorized file:

```bash
PYTHONPATH=src python -m event_normalizer /private/events.jsonl.gz \
  --attack-mappings --output /private/normalized.jsonl
PYTHONPATH=src python -m event_normalizer.correlation_cli /private/events.jsonl.gz \
  --include-evidence --output /private/correlation.json
PYTHONPATH=src python -m event_normalizer.evidence_verify /private/events.jsonl.gz \
  /private/correlation.json
```

Use a trusted private parent. Correlation's `--output` now publishes only after the
complete bounded batch succeeds, preserving a prior report if validation or ordinary
file publication fails. Shell redirection still truncates independently of validation.
From the repository
root, `python -m lab run gzip-events` exercises all three commands with temporary
synthetic input: four events, one candidate, four evidence references, three corrupt
input rejections and both prior normalized/correlation files preserved. Prepared with Codex assistance.

Truncated streams, bad checksums and invalid compressed data return exit 2 without a
traceback. A late gzip failure cannot publish a partial `--output` file. Streaming
stdout can retain a prefix on failure, so its consumer must check the exit status.
Malformed decompressed JSON, invalid UTF-8 and expanded overlong lines also reject.
Concatenated gzip members form one decompressed stream with continuous line numbers.
Selected decompressed lines retain the existing 1 Mi-character limit, and correlation
retains its 10,000-event limit. All three file commands now also enforce a total
expanded-input budget of 16 MiB by default, counting bytes before UTF-8 decoding
and newline conversion. Plain input uses the same byte budget. All gzip members,
blank lines and ignored records count toward it. The complete gzip footer is still
checked when input exactly reaches the budget.

For a reviewed larger file, pass `--max-input-bytes INTEGER` consistently to each
command. The allowed range is 1 byte to 1 GiB; there is no unlimited-file mode.
For example, `--max-input-bytes 33554432` selects 32 MiB. A file that previously
exceeded 16 MiB now needs an explicit larger selection or smaller separately reviewed
inputs. Budget rejection returns exit 2, preserves the prior normalized `--output`
and emits no correlation/reproduction success document. Streaming stdout can retain
a prefix. The limit is a resource selection, not a source-byte identity or policy pin.

The file budget does not apply to text stdin or caller-supplied stream APIs; their
existing incremental contracts remain. It is not an output disk quota, event cap for
normalization, compressed-byte cap or CPU deadline. Empty gzip members/padding and
parser costs still depend on the selected inputs/runtime. Do not treat this as a
hostile-input sandbox. Prepared with Codex assistance.

Version-2 correlation references continue to cover canonical parsed events, with
line numbers in the decompressed JSONL. Recompression with different headers can
reproduce the same report. There is no compressed-byte pin or source-authentication
claim. Use the separate [original Zeek text review](#review-an-original-text-log-in-one-workflow)
when that text format and exact original-byte binding are required.
The implementation follows Python's [gzip file and error contracts](https://docs.python.org/3/library/gzip.html),
checked December 12, 2026. No external decompressor or new dependency is required.

## Add ATT&CK candidates

Use `--attack-mappings` to add conservative MITRE ATT&CK candidates:

```bash
PYTHONPATH=src python -m event_normalizer input.jsonl --attack-mappings
```

Every candidate includes a technique ID, tactic, confidence, rule ID, and the exact
event fields that caused the mapping. Explicit Suricata technique metadata receives
medium confidence. One incomplete Zeek SYN can produce only a low-confidence T1046
candidate because a single failed connection does not prove scanning.

## Correlate repeated attempts

Run the included inert Zeek fixture through normalization and correlation:

```bash
PYTHONPATH=src python -m event_normalizer.correlation_cli tests/fixtures/repeated_attempts.jsonl
```

The JSON report contains `events_read: 4`, `finding_count: 1`, and one medium-confidence
T1046 candidate for source `192.0.2.10` with four attempts against four target pairs.
It contains no raw records. No packets or network requests are sent. Standard input
is supported when the path is omitted or `-`. To retain the complete report directly:

```bash
review_dir=$(mktemp -d)
PYTHONPATH=src python -m event_normalizer.correlation_cli tests/fixtures/repeated_attempts.jsonl \
  --include-evidence --output "$review_dir/correlation.json"
PYTHONPATH=src python -m event_normalizer.evidence_verify tests/fixtures/repeated_attempts.jsonl \
  "$review_dir/correlation.json"
```

Expect `status: reproduced`, four events, one candidate and four evidence references.
`--output` (or `-o`) writes no report to stdout. A new or replacement report is mode
0600 on POSIX and appears through the same complete temporary-file publisher used by
normalization. Malformed tails, invalid gzip checksums, expanded-budget rejection,
flush failure or failed replacement preserve the prior report and clean the attempt's
temporary file. Empty valid input produces a complete zero-finding report.

Input/output aliases, hardlink aliases, output symlinks and special outputs reject.
Publication replaces a regular output inode, including its prior metadata. Trusted
ancestors, cooperative writers and enough private temp space remain required. There
is no power-loss durability or concurrent-writer guarantee. Output `-` remains the
default stdout behavior; shell redirection can still truncate an earlier report.
Reports include network identifiers and need private handling outside Git. Remove
the temporary directory after review. Prepared with Codex assistance.

The command validates the whole batch before printing a report. Invalid input exits
2 with a source name and line number, without a partial success report. Batches are
limited to 10,000 non-empty events and lines to 1 Mi characters, including the newline.
This is an in-memory analyst tool, not a high-volume streaming collector. Source and
destination addresses can still be sensitive; keep real reports outside Git.

Add `--include-evidence` to emit report version 2. Each finding then lists only the
supporting records, with their one-based input line numbers and `event_sha256`.
Blank lines still count toward line numbers; completed connections are excluded.
References follow the finding's timestamp/target order and retain duplicate records.
The digest covers the original parsed JSON event, serialized as sorted UTF-8 JSON
with compact separators and finite numbers. JSON whitespace and key order do not
affect it. It is not a byte digest of the source file or proof of authenticity.
Keep the original input for review. The default version 1 report and the API's
`to_dict()` output remain unchanged; API objects expose zero-based `event_indices`.

The Python API also groups repeated Zeek `S0` connections from one source:

```python
from event_normalizer import correlate_repeated_attempts

findings = correlate_repeated_attempts(normalized_events)
```

The default rule requires at least four incomplete SYN attempts against at least three
distinct destination and port pairs within 60 seconds. Windows are deterministic and
non-overlapping. A finding is a medium-confidence investigation candidate, not proof
of scanning or compromise.

## Run tests

```bash
python -m unittest discover -s tests -v
```

## Measure local normalization throughput

Run the deterministic benchmark without contacting external systems:

```bash
PYTHONPATH=src python -m event_normalizer.benchmark_cli --events 50000 --rounds 5
```

The command emits machine-readable JSON with every timing sample and a description of
excluded work. See [the throughput notes](docs/THROUGHPUT.md) for the recorded local
run and its limitations.

To measure the complete plain/gzip file command instead, including JSON decoding,
normalization and private output publication, run:

```bash
PYTHONPATH=src python -m event_normalizer.file_benchmark --events 50000 --rounds 3
```

The [file-cost guide](docs/FILE_COSTS.md) explains output parity, per-sample wall/CPU
time, whole-process peak memory, retained reports and cache limits. Only synthetic
owned fixtures are generated. This adds measurements, not new input-budget defaults.

The same command accepts `--workload suricata --events 25000` for nested synthetic
EVE alerts. Zeek remains the default. Workload identity and byte sizes are retained
in every report; compare each report's scope before interpreting its rates.

## Example

```python
from event_normalizer import normalize_event

event = normalize_event(
    {
        "timestamp": "2026-09-12T18:30:00Z",
        "event_type": "alert",
        "src_ip": "10.0.0.10",
        "src_port": 51514,
        "dest_ip": "10.0.0.20",
        "dest_port": 443,
        "alert": {"severity": 2},
    }
)

print(event.to_dict())
```

## Reproduce a saved correlation report

From this project directory, save the evidence-bearing report and check it in a
separate process using only Python's standard library:

```bash
PYTHONPATH=src python -m event_normalizer.correlation_cli tests/fixtures/repeated_attempts.jsonl \
  --include-evidence --output /private/correlation-review.json
PYTHONPATH=src python -m event_normalizer.evidence_verify tests/fixtures/repeated_attempts.jsonl \
  /private/correlation-review.json
```

Expect `status: reproduced`, `events_read: 4`, `finding_count: 1`, and
`evidence_references: 4`. Use an existing trusted private parent. Keep authorized
input and reports outside Git. `--output` replaces a report only after complete
validation. Verification does not write either input. It requires the complete version 2
report, including finding fields, counts, ordering, source lines, and event digests.
JSON key order and whitespace inside a line may differ, but inserted blank lines
change source references. Version 1, duplicate report fields, unknown or changed
fields, malformed input, and reports exceeding 16 MiB fail with exit 2 and no success
document. Existing correlation batch limits still apply. Empty batches can reproduce
with zero findings. Reproduction establishes consistency with this implementation,
not independent detection accuracy, authentic source data, or proof of compromise.

## Hand off an exact saved JSON Lines file

The original JSONL review records the SHA-256 of the actual plain or gzip
file as well as the complete version 2 correlation report. A gzip file
repacked with different header bytes can produce the same findings, but
cannot reproduce a review for the earlier file. Keep both pins independently.

From this project directory:

```sh
input=tests/fixtures/repeated_attempts.jsonl
input_pin=$(python -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$input")
PYTHONPATH=src python -m event_normalizer.jsonl_review create "$input" \
  --scope synthetic --expected-input-sha256 "$input_pin" --output review.json
```

The result prints `status: created`, `events_read: 4`,
`finding_count: 1` and the new `report_sha256`. Retain that digest separately.
Assign the retained report digest to `REPORT_PIN`. Replay returns `status: reproduced`:

```sh
PYTHONPATH=src python -m event_normalizer.jsonl_review verify "$input" review.json \
  --scope synthetic --expected-input-sha256 "$input_pin" \
  --expected-report-sha256 "$REPORT_PIN"
```

The command requires the exact contents of both files to match their selected
pins, then checks every field of the newly generated report. One-based evidence
references still identify decompressed text lines, including blank-line
positions. This workflow caps stored and expanded input and report separately
at 16 MiB. It retains the existing event and line bounds. The output is private
and cannot overwrite an existing path. Use regular files in trusted directories.
Keep originals and reports outside Git. A matching digest checks byte identity,
not sensor authenticity or detection accuracy. Prepared with Codex assistance.

From the repository root, run `python -m lab run mixed-jsonl-review` for the
complete synthetic handoff. It reads four Zeek observations and a Suricata alert
from one gzip file, replays the published report, and rejects a gzip repack of
the same expanded text. Expect `events_read: 5`, `finding_count: 1`, and
`zeek_evidence_lines: [1, 4, 5, 6]`. Line 2 is the alert and line 3 is blank.
The count includes the alert, but this rule uses only incomplete Zeek connections.
The recipient summary includes `events_by_source: {"suricata": 1, "zeek": 4}`.
Add `--source-counts` to either `create` or `verify` above to get that extra
stdout field. It counts successfully normalized records by sensor family; blank
lines and absent families are omitted. Saved report bytes and finding evidence
are unchanged. The count says what the file contained, not which sensors were
deployed or how many events they might have missed.
No sensors run. The exercise removes its temporary files.

### Trace one reproduced finding line

Use the line number in the reviewed finding's evidence list. After retaining
the report and its pin, run from this project directory:

```bash
PYTHONPATH=src python -m event_normalizer.jsonl_review trace \
  /private/capture.jsonl.gz /private/review.json --scope authorized \
  --expected-input-sha256 "$INPUT_SHA256" --expected-report-sha256 "$REPORT_SHA256" \
  --line 4 --output /private/selected.jsonl
```

Trace reproduces the complete review before writing only the selected original
record to a new mode 0600 file. Physical line numbers include blank lines; for
gzip they refer to expanded text. Leading spaces and LF, CRLF or a missing
terminator are preserved. A valid input record outside the finding cannot be
exported by this command. The bundled mixed-input demo traces line 4 but does
not select the unrelated Suricata record. Stdout returns the line number and
digests, without printing the record. Keep the extracted line private; it can
contain network addresses or identifiers. Replay proves consistency with saved
bytes, not source authenticity or a live event.


## Review an original text log in one workflow

Use the [original-log review guide](docs/ORIGINAL_ZEEK_REVIEW.md) to create and
reproduce a private correlation report directly from one plain/gzip text log.
It binds the original bytes and original text-line references without retaining
an intermediate JSONL file. For the temporary synthetic example from the repository
root, run `python -m lab run zeek-review`.

## Limitations

- ATT&CK output contains investigation candidates, not confirmed attacker behavior.
- The mapper recognizes a small allowlist of technique IDs and ignores unknown IDs.
- Correlation covers Zeek `conn` records and the normalizer's `connection` fallback
  when `_path` and `log_type` are absent, with the exact `S0` and `S` evidence
  pair. It does not infer intent or inspect packet payloads.
- Correlation is an in-memory batch API and CLI. High-volume streaming is
  not implemented yet.
- Only a small common field set is mapped; vendor-specific data remains in `raw`.
- The normalization command bounds each line but has no total event/disk/time quota.
  Stdout and the stream API can retain a successfully processed prefix on failure;
  `--output` publishes only after complete validation. The separate correlation
  command has batch and line limits and emits no partial success report.
- No external systems are contacted.
