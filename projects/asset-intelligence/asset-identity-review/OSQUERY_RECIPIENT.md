# Reproduce a received saved-osquery host review

The saved-export adapter retains a review and native row lineage, but its creation
command is not a verifier for a received report. This separate standard-library
recipient command checks independently selected originals and reproduces the entire
existing review before returning a minimized confirmation. It changes no source,
grouping, identifier, report format or ownership state. Prepared with Codex assistance.

## Run the complete offline exercise

From the repository root, with Python 3.11 or newer on POSIX:

```bash
python -S -m lab run osquery-hosts
```

The existing exercise still reports four observations, three groups, one matched
group and no conflicting components. It now creates a private report through the
legacy CLI and verifies it through the real recipient CLI, then rejects an edited
native row count even after its report digest is recomputed. Selected output:

```json
{"status":"osquery_host_review_exercise_passed","record_count":4,"group_count":3,"matched_group_count":1,"unresolved_component_count":0,"original_row_count":2,"complete_recipient_reproduced":true,"repinned_lineage_edit_rejected":true,"collector_executed":false}
```

Temporary originals, report and confirmation are removed. No package installation,
osquery process, sensor, DNS lookup, cloud resource or network request is used.
The original fixture exercise's two negative cases remain unchanged.

## Select exact originals and peer order

First follow [saved osquery review](OSQUERY_REVIEW.md) to create a report from a
permitted original export, pinned context and one to seven peers. Retain those exact
files and their trusted source revision outside Git. Independently retain the raw
export, context, complete received report and every peer's SHA256, together with
peer order, namespace and scope. Pins beside an untrusted delivery do not establish
trust. The verifier does not choose a winning source or treat a supplied capture
time as authenticated time.

```bash
python projects/asset-intelligence/asset-identity-review/osquery_receipt.py \
  original-system-info.json collection-context.json received-review.json \
  --peer-source peer-one.json --expected-peer-sha256 "$PEER_ONE_PIN" \
  --expected-export-sha256 "$EXPORT_PIN" \
  --expected-context-sha256 "$CONTEXT_PIN" \
  --expected-report-sha256 "$REPORT_PIN" \
  --namespace reviewed-assets --scope authorized \
  --output /absolute/private/confirmation.json
```

These paths and shell variables are placeholders for your independently selected
files and pins. Repeat `--peer-source` and `--expected-peer-sha256` in matching order
for each additional peer. Omission, substitution, reordering under old pins or a
namespace/scope mismatch rejects the complete operation. If the complete peer order
is changed and repinned, the received old report must still reproduce every input
reference and group under that new selection; it cannot be repaired by repinning
only the report.

The CLI checks the report pin before opening any original paths, then checks the
context pin before opening the export/peers. The API checks every original pin
before context or event interpretation. It reruns the current saved-export adapter
and existing grouping rules, and compares the entire strict canonical JSON report.
Object formatting may differ, but array order and JSON types remain significant.
Duplicate fields, unknown/missing fields, malformed JSON, non-finite numbers and any
changed count, normalized observation, group, finding or lineage reject. A recomputed
report digest alone cannot repair changed contents.

## Preserve native row lineage and limits

The raw osquery export digest stays separate from its derived host-source digest.
Original row N still maps to `system-info-row-N` in derived input 1. Omitted osquery
columns remain outside the projection, but changing even an omitted column changes
the selected raw-export identity and cannot reproduce an old lineage block.
Conflicting strong-ID components remain unresolved. Shared hostnames alone still
never merge hosts. The UUID/hostname meanings follow the upstream
[system_info table definition](https://github.com/osquery/osquery/blob/master/specs/system_info.table),
which describes a system-provided ID, not proof of unique physical host identity.
No live or native collector behavior was tested here.

Exports/peers retain their existing 1 MiB and 1000-record per-source limits; context
is bounded to 64 KiB and report to 16 MiB. One to seven peers are required, with no
truncation. Reads use the existing no-follow, nonblocking regular-file helper.
Trusted ancestors and cooperative file handling remain prerequisites; there is no
file locking, same-user isolation or power-loss guarantee.

With `--output`, a new mode-0600 confirmation is created exclusively; existing files
and symlinks are preserved. It contains digest references and aggregate counts,
not raw hostnames, UUIDs, context labels or observations. These references can still
be sensitive, so keep the confirmation private. Without `--output`, only a minimized
status/count summary is printed. Errors omit private paths and parser contents.
Exit 0 means complete reproduction, including unresolved identity conflicts; exit 2
means rejection or an input/output error. Failures publish no partial confirmation.

This unsigned confirmation establishes byte/model consistency only. It does not
authenticate sources, humans, capture time, complete collection, current policy,
physical identity, accepted operational ownership or remediation. Existing enrolled
source and host-responsibility workflows retain their separate contracts. No received
source code is restored or executed, and historical model dispatch remains unavailable.
Next: decide whether recipients need a minimized viewing surface for this exact
native-format review before adding another representation.
