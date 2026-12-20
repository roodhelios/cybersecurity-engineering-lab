# Review original text logs with application and capture claims

The original-text reset review previously stopped before the combined case, which
required a separate JSON Lines connection export. This adapter converts one pinned
plain/gzip Zeek text log in memory, applies the unchanged combined application and
capture-quality rules, and maps selected connections to original text evidence.

From the repository root, with Python 3.11 or newer:

```bash
python -m lab run tcp-reset-text-case
```

Expect `zeek_text_evidence_case_exercise_passed`, one finding, three original
evidence references, two application matches and one missing application claim.
Capture signals contain one `gap_or_loss_reported`, one `no_ack_signal` and one
`no_measurement_supplied`. No finding is suppressed. The standard-library exercise
uses synthetic files, sends no packets and retains no output.

## Retain and reproduce a case

Keep originals and output in an owned private directory outside Git. Independently
select exact lowercase SHA-256 pins for the source, application context and capture
loss originals. A pin copied from the sender does not authenticate a sensor.

```bash
python projects/network-defense/tcp-reset-review/zeek_text_case.py review \
  conn.log.gz application-context.json capture-loss.jsonl \
  --expected-source-sha256 "$SOURCE_SHA256" \
  --expected-context-sha256 "$CONTEXT_SHA256" \
  --expected-loss-sha256 "$LOSS_SHA256" \
  --scope authorized --peer reviewed-worker --min-resets 3 --window-seconds 60 \
  --context-skew-seconds 2 --output /absolute/private/case.json
```

Expect `zeek_text_evidence_case_created` and the exact report digest. No converted
file is written. Output is private mode 0600 and preserves an existing destination.
Use `verify` with the same three originals, independent settings, and positional
`/absolute/private/case.json` instead of `--output`; add
`--expected-report-sha256 "$REPORT_SHA256"`. Expect
`zeek_text_evidence_case_reproduced`. Every nested field and reference is regenerated
and compared; re-pinning edited references cannot make them reproduce. Errors
return 2 without echoing private input, report content or filenames.

For a single-file transfer with a recipient replay command, use the
[private case handoff](ZEEK_CASE_HANDOFF.md).

## Keep original text references in the private table

```bash
python -S projects/network-defense/tcp-reset-review/evidence_case_table.py demo --source-format zeek-text
```

Expect `tcp_reset_case_table_exercise_passed` and `original_zeek_lines: [9, 11, 13]`.
For a retained case, follow the [table create and verify commands](EVIDENCE_CASE.md#review-finding-connections-in-a-private-table)
with `--source-format zeek-text`, the original text or gzip file in place of
the JSONL input, and the original-text case report above. Keep the same reviewed
pins and settings. The table adds `original_zeek_line`; `connection_line` still
identifies the derived JSONL row. A compressed source's original line numbers
refer to decompressed text, including headers. The table adds no raw addresses,
connection IDs or payloads, and replay rejects edited line references.

The [text-import guide](ZEEK_TEXT.md) defines the accepted Zeek header/type subset,
fixed-point timestamp precision and bounded plain/gzip handling. The
[application](APPLICATION_CONTEXT.md) and [capture-quality](CAPTURE_QUALITY.md)
contracts are unchanged, including exact UID claims, selected observation skew,
explicit peer selection and measurement intervals. Empty capture input means no
measurements supplied; missing application claims remain explicit nulls.

## Read the two line-number spaces

`connection_case` retains the unchanged native combined report, including derived
JSONL line numbers and its derived-source digest. `original_finding_connections`
contains the same ordered finding connections with:

| Field | Meaning |
| --- | --- |
| `connection_line`, `derived_connection_line` | One-based converted JSONL row |
| `original_line` | One-based decompressed Zeek text line, including header lines |
| `original_line_sha256` | Original row bytes without LF or CRLF terminator |
| `application_context` | Supplied context record reference or null |
| `measurement_line` | Original loss JSONL row reference or null |

For the bundled example, derived rows 1, 3 and 5 map to text lines 9, 11 and 13.
Gzip source pins bind the compressed bytes; original-line hashes bind decompressed
rows. Changing a compressed header or an ignored Zeek comment changes the original
identity even if derived findings stay the same. The model digest binds the current
adapter, converter, importer and native review sources; it does not authenticate
historical code or provide historical-model execution.

Retained reports contain private connection identifiers, addresses and supplied
claims. The printed verification summary omits those details. Original inputs
remain bounded at 8 MiB compressed/plain and expanded connection text, 2 MiB each
for context/loss, with existing row limits. The complete case is capped at 72 MiB.
POSIX readers refuse final symlinks, directories and FIFOs; captures are bounded
reads, not simultaneous immutable filesystem snapshots.

No source truth, sensor association, clock alignment, capture completeness or reset
cause is verified. Joined claims are not independent corroboration. Missing context
and zero reported loss are not benign verdicts. No live Zeek deployment, PCAP,
application instrumentation or attack is exercised.

```bash
python -m unittest discover -s projects/network-defense/tcp-reset-review/tests -v
python -m unittest discover -s tests -p test_lab_entrypoint.py -v
```

Next: explicit independently reviewed sensor and application provenance before
treating supplied UID/peer/time associations as authenticated evidence.
