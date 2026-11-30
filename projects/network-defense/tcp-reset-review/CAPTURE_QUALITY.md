# Saved capture-quality context

Reset findings can be difficult to interpret when the sensor's saved measurement
context is missing. This separate standard-library workflow retains Zeek
`capture_loss.log` JSON Lines claims beside the unchanged TCP reset review. It never
captures traffic, runs Zeek, contacts a sensor or suppresses a finding.

From the repository root, Python 3.11+ on POSIX:

```bash
python -m lab run tcp-reset-quality
```

Expect `tcp_reset_capture_quality_exercise_passed`, one finding, zero suppressed
findings and these connection counts:

```json
{
  "gap_or_loss_reported": 1,
  "no_ack_signal": 1,
  "no_measurement_supplied": 1
}
```

All fixture metadata is original and synthetic. The example is not a packet capture,
malware sample, sensor benchmark or evidence of an incident. Zero ACKs remain
insufficient measurement signal even when a supplied percentage says zero.

## Retain and reproduce a private review

This Bash recipe creates a private temporary directory. For real authorized evidence,
keep originals/reports outside Git and obtain selected hashes through an independent
trusted review channel. Hashes computed beside untrusted files do not authenticate them.

```bash
review_dir=$(mktemp -d)
project=projects/network-defense/tcp-reset-review
source="$project/examples/connections.jsonl"
loss="$project/examples/capture-loss.jsonl"
source_pin=$(sha256sum "$source" | cut -d ' ' -f 1)
loss_pin=$(sha256sum "$loss" | cut -d ' ' -f 1)
common=("$source" "$loss" --scope synthetic --peer fixture-worker
  --min-resets 3 --window-seconds 60
  --expected-source-sha256 "$source_pin" --expected-loss-sha256 "$loss_pin")
python "$project/capture_quality.py" review "${common[@]}" --output "$review_dir/quality.json"
report_pin=$(sha256sum "$review_dir/quality.json" | cut -d ' ' -f 1)
python "$project/capture_quality.py" verify "${common[@]}" "$review_dir/quality.json" \
  --expected-report-sha256 "$report_pin"
```

Creation returns `tcp_reset_capture_quality_created`; verification returns
`tcp_reset_capture_quality_reproduced`. The mode-0600 report contains the complete
original reset review, selected measurement claims and line/digest references.
CLI summaries omit UIDs, peer names, addresses and original metadata. Remove this
temporary example when finished: `rm -r -- "$review_dir"`. Existing output is never
replaced. Partial staging files are cleaned up on ordinary failure; publication is
not a power-loss guarantee. Trust private parent directories and cooperative writers.

## Supported saved input and interpretation

The original connection-log contract is unchanged. Loss data is a separate UTF-8
JSON Lines file with required `ts`, `ts_delta`, `peer`, `gaps`, `acks`, `percent_lost`.
Additional fields are ignored but remain covered by the original-byte digest.
Bounds: 2 MiB, 10,000 rows, 64 KiB per row, nonnegative numeric epoch seconds through
253402300799, interval greater than zero and at most 86,400 seconds, unsigned 64-bit
integer counts and percentage from 0 to 100. Booleans and numeric strings reject.
Timestamps/intervals/percentages accept at most 18 fractional digits; exact arithmetic
does not imply clock accuracy. ISO timestamp strings, TSV, gzip and longer intervals
are unsupported. An empty loss file is accepted and yields missing measurements.

Select one exact bounded peer name independently and supply it again during replay.
All rows, including other peers, must validate. Duplicate keys, nonfinite values,
blank rows and overlapping same-peer intervals reject the entire input. Adjacent
intervals are allowed. The review convention is `(ts - ts_delta, ts]`: the left endpoint
is excluded and the measurement timestamp included. For each finding connection's
recorded start time, retain its matching measurement line or an explicit missing state.
Other peers never fill the selected peer's gaps. This is timestamp association,
not evidence that this peer monitored the connection or its entire duration.

Measurements retain the original row hash/line, interval, counts and supplied percentage
as decimal strings where appropriate. Percentages are not recomputed, averaged or
used as finding severity. Positive gap/count or percentage claims remain visible,
including odd combinations with zero ACKs. These are validated structural claims,
not a verification that Zeek produced internally consistent measurements.

Zeek's [CaptureLoss contract](https://docs.zeek.org/en/lts/scripts/policy/misc/capture-loss.zeek.html)
describes measurement intervals, peers and a TCP gap-based signal. Its
[log guide](https://docs.zeek.org/en/v7.2.2/logs/capture-loss-and-reporter.html)
clarifies that `0.412308930008045` means roughly 0.4123 percent, not 41.23 percent.
The separate notice threshold uses a different fraction convention and is not
implemented here. Gap observations do not identify where loss occurred. Zero
reported loss does not establish complete collection, visibility of every flow,
absence of asymmetric routing, source truth or a benign reset cause.

Verification checks every report field against exact originals, selected scope,
peer, reset thresholds and current model-source digests. Changing a report and
re-pinning it still fails if its contents do not reproduce. This is unsigned
same-model consistency, not historical model dispatch, sensor authentication,
trusted time, global freshness or proof of permission. No live integration was tested.

Run `python -m unittest discover -s projects/network-defense/tcp-reset-review/tests`.
Next: separately bind the peer-to-connection collection context and clock evidence,
while retaining incomplete coverage. Prepared with assistant support.
