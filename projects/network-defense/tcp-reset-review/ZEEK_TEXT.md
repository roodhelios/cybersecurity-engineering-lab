# Review native Zeek text logs for recorded reset patterns

The existing reset review requires JSON Lines. This separate workflow takes a saved
plain or gzip Zeek tab-separated `conn.log` directly, using the Lab's existing text
importer and unchanged reset-window rules. It retains both original and derived
line references so conversion does not hide where a finding came from.

From the repository root, Python 3.11+ on POSIX, with no packages or services:

```bash
python projects/network-defense/tcp-reset-review/zeek_text_review.py demo
```

Expect `zeek_text_reset_exercise_passed`, six records, one finding, three original
evidence references and `changed_original_rejected: true`. The bundled text fixture
is synthetic metadata with the same six connections as the existing JSON example.
It opens no capture, runs no Zeek process and sends no packets.

## Retain and reproduce a review

Select a permitted saved log and keep its exact SHA-256 independently. Use a new
report path in a private directory with trusted ancestors:

```bash
python projects/network-defense/tcp-reset-review/zeek_text_review.py create \
  /private/conn.log.gz --expected-input-sha256 "$SOURCE_PIN" \
  --scope owned --min-resets 3 --window-seconds 60 \
  --output /private/new-reset-review.json
```

For synthetic fixture input, use `examples/connections.log` under this project and
`--scope synthetic`. Keep the returned `report_sha256` separately, then reproduce
all fields against the original and independently chosen review settings:

```bash
python projects/network-defense/tcp-reset-review/zeek_text_review.py verify \
  /private/conn.log.gz /private/new-reset-review.json \
  --expected-input-sha256 "$SOURCE_PIN" --expected-report-sha256 "$REPORT_PIN" \
  --scope owned --min-resets 3 --window-seconds 60
```

Expect `zeek_text_reset_review_reproduced`. Stdout contains counts and digests, not
addresses, UIDs or source lines. Retained reports include finding identifiers and
must stay private. Outputs are mode 0600 and never overwrite an existing path.
Failures return 2 with a fixed diagnostic. Publication errors can leave a completed
destination; inspect privately before retrying. No power-loss guarantee is claimed.

## Read the evidence correctly

The outer `input_sha256` identifies every original byte, including compressed bytes
when applicable. `compression` and byte counts describe that selected input.
`reset_review` is the existing native report over derived JSON Lines, including its
own input hash and derived-line hashes. Those references have not been relabelled
as original evidence.

`original_finding_references` joins each native finding/converted line/UID to a
1-based original decompressed text line and its SHA-256, excluding its LF or CRLF
terminator. For the fixture, converted lines 1, 3 and 5 map to original lines 9,
11 and 13. Gzip offsets are not byte offsets into the compressed file.

The adapter uses declared column order, then preserves the original fixed-point
`ts` token as exact decimal JSON seconds. This avoids using the common importer's
floating-point timestamp projection for the reset window. Timestamp precision is
at most six decimal places, with the native timestamp range and inclusive window
rules retained. Reordering valid columns does not change native findings.

## Supported subset and limits

The common importer requires tab separation, `#path conn`, unique `#fields` with
matching `#types`, and its selected connection fields including `history`. Required
identity fields cannot be unset; TCP review additionally requires a known state and
unique UID. Unknown/late/repeated headers, records after `#close` and malformed rows
reject the batch. Unsupported input is rejected rather than guessed.

Original and expanded input are each limited to 8 MiB. The common importer's
20,000-line/10,000-event bounds apply, with a stricter 64 KiB original data-row bound.
Reports are limited to 16 MiB. Only one log is selected. Native JSON, combined-case
and read-only reproduction commands retain their existing behavior. This adapter
uses trusted checkout code; it does not load code from a log or retained report.

The format choices follow the primary [Zeek log tutorial](https://docs.zeek.org/en/current/tutorial/logs.html)
and [Conn::Info schema](https://docs.zeek.org/en/lts/scripts/base/protocols/conn/main.zeek.html#type-Conn::Info).
Site schemas can differ; this importer supports a bounded subset. A reproduced
report establishes current-model consistency, not source authenticity, collection
completeness, sender attribution, reset injection or malicious activity. Hash pins
need independent trusted selection. Matching source/report pairs are not signatures.

Next: connect separately supplied application and capture-quality claims to this
original-text lineage without converting their references by guesswork.
Prepared with assistant support and original synthetic metadata.
