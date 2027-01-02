# Cybersecurity Engineering Lab

Python tools for turning saved security telemetry, authorization decisions and
analysis notes into evidence another engineer can reproduce and review.

The project reimplements and extends prior coursework with assistant support.
Examples use synthetic local data. Nothing here deploys cloud resources, scans
hosts, sends packets or runs malware.

For a short cloud security exercise, run `python -m lab run terraform-iam-coverage`.
It explains three offline review outcomes with synthetic Terraform JSON:
no supported policy, one scoped policy and one policy with findings. See the
[coverage walkthrough](projects/cloud-security/aws-cost-plan/README.md#review-iam-policies-in-a-terraform-plan).

To retain and hand off an exact saved-plan review, run
`python projects/cloud-security/aws-cost-plan/demo_terraform_iam_review.py`.
The [retained IAM review guide](projects/cloud-security/aws-cost-plan/docs/terraform-iam-review.md)
shows private creation and complete recipient replay, with coverage counts and
unchanged static policy rules. It never connects to AWS or verifies effective access.

For a safe malware-note example, run `python -m lab run malware-note-coverage`.
It contrasts note requirements, missing references and pinned evidence replay
without opening a sample. See the [inert-note guide](projects/malware_analysis/README.md).

For tables backed by enrolled source-key claims, the [source authentication guide](projects/asset-intelligence/asset-identity-review/SOURCE_AUTH.md#export-and-reproduce-an-enrolled-source-table)
now supports private CSV export and complete recipient reproduction through the
existing signed review command. Source truth and latest-policy selection remain
unverified. To bind a table to the signed policy revision retained by a recipient,
use the [selected-policy table commands](projects/asset-intelligence/asset-identity-review/SOURCE_POLICY_STATE.md#export-a-table-under-the-selected-revision).
They recheck that state and every source claim without advancing it or selecting
globally latest policy.

## Start with a complete offline exercise

For a table of host identity claims under independently pinned source constraints,
run `python -m lab run asset-source-table`. The [constrained table guide](projects/asset-intelligence/asset-identity-review/SOURCE_TABLE.md)
keeps all groups and conflicts, checks identifier grants and capture bounds, and
reproduces a received CSV from its originals. It does not establish source truth
or accepted asset ownership.

From the repository root, use Python 3.11 or newer on POSIX:

```bash
python -m lab list
python -m lab explain cloudtrail-archive
python -m lab run cloudtrail-archive
```

To narrow the catalog to a topic and declared dependency level:

```bash
python -m lab list --area network-defense --dependencies standard-library
python -m lab list --area asset-intelligence --dependencies optional --format json
```

The first command lists six network exercises in catalog order. Available areas
appear in `python -m lab list --help`. `optional` selects entries declaring extra
requirements, not packages missing from your environment. Filters combine; no
matches returns an empty JSON list or a text notice with exit 0. Default listing
and JSON fields are unchanged. Selection imports no exercise and checks no readiness.

No account, package installation or AWS connection is needed for the CloudTrail exercise.
Use `explain NAME` before running any catalog entry to see its actual Python
command, repository-relative entry point, declared dependencies and nearest project
README. `--format json` provides the same selection for local navigation tools.
Inspection imports no exercise, installs nothing and does not verify dependencies
or readiness. For example, `python -m lab explain dns-recipient` points to the DNS
guide and optional signing requirements; it does not create keys or run signatures.
Commands shown use `python` as a portable label; `lab run` uses your active interpreter.
Prepared with Codex assistance.
The CloudTrail exercise retains a synthetic case, its ordered plain/gzip originals and an
allowlisted model-source snapshot, removes the separate originals, then restores
and reproduces the evidence. Selected output fields:

```json
{
  "status": "cloudtrail_archive_exercise_passed",
  "originals_removed": true,
  "exact_bytes_restored": true,
  "restored_code_files": 0,
  "negative_cases_rejected": 3
}
```

All generated files are temporary. Archived code is never restored or executed.
This proves local byte and model consistency, not source truth, containment or
recovery of an AWS account. The [archive guide](projects/cloud-security/aws-cost-plan/docs/cloudtrail-archive.md)
shows retained-file commands, publication bounds and trust requirements.

## Review your saved telemetry

The root command now creates, reproduces and traces private reviews of your owned or
explicitly authorized JSONL and Zeek text logs, including gzip, without changing
directories or setting `PYTHONPATH`:

```bash
python -m lab telemetry create INPUT --input-format jsonl --scope owned \
  --expected-input-sha256 REVIEWED_INPUT_SHA256 --output NEW_PRIVATE_REPORT
python -m lab telemetry verify INPUT PRIVATE_REPORT --input-format jsonl --scope owned \
  --expected-input-sha256 REVIEWED_INPUT_SHA256 --expected-report-sha256 REVIEWED_REPORT_SHA256
```

Use `--input-format zeek-text` for the supported saved `conn.log` text subset.
Replace all placeholders through your review process. The [saved-telemetry quickstart](docs/saved-telemetry.md)
provides a copyable fixture example, selected output, report compatibility and limits.
Both formats reuse the existing project reviewers. Outputs keep original-byte and
line references; stdout omits addresses, connection IDs and paths. No sensor or
network is started, and no-findings output is not evidence of safety.

Use `python -m lab telemetry references` with the same input, report, pins, format,
scope and a new `--output` path to list valid original line numbers privately.
The [reference listing example](docs/saved-telemetry.md#list-valid-original-references-before-tracing)
shows the complete command without opening the operational report.

To extract a cited original text line after complete replay:

```bash
python -m lab telemetry trace INPUT REPORT --input-format zeek-text --scope owned \
  --expected-input-sha256 REVIEWED_INPUT_SHA256 --expected-report-sha256 REVIEWED_REPORT_SHA256 \
  --line ORIGINAL_LINE --output NEW_PRIVATE_TSV
```

JSONL uses the same interface with `--input-format jsonl`.
The [copyable trace example](docs/saved-telemetry.md#trace-a-finding-to-one-private-original-line)
explains original versus converted line numbers, private output and source limits.

## Choose a project

| Area | Working local behavior | Guide |
| --- | --- | --- |
| Detection engineering | Normalize Suricata/Zeek events, correlate connections and retain original-line evidence | [Event pipeline](projects/detection-engineering/event-normalizer/README.md) |
| Zero Trust | Verify signed requests and replay bounds, evaluate OPA policy fixtures and audit integrity | [Aegis authorization core](projects/zero-trust/aegis-threat-model/README.md) |
| Cloud security | Review supplied IAM/CloudFormation/Terraform plans and reproduce saved CloudTrail cases | [AWS security tools](projects/cloud-security/aws-cost-plan/README.md) |
| Asset intelligence | Compare scoped saved DNS observations, review mismatches and verify enrolled-key task claims | [DNS workflow](projects/asset-intelligence/dns-review/README.md) |
| Asset identity | Review mock sources or a pinned saved osquery export, retaining unresolved identifier conflicts | [Identity review](projects/asset-intelligence/asset-identity-review/README.md), [saved host import](projects/asset-intelligence/asset-identity-review/OSQUERY_REVIEW.md) |
| Network defense | Reconcile saved ARP changes and Linux neighbor snapshots with supporting evidence | [ARP consistency](projects/network-defense/arp-consistency/README.md) |
| TCP reset triage | Group saved Zeek reset-state claims with original-line references | [TCP reset review](projects/network-defense/tcp-reset-review/README.md) |
| Safe malware analysis | Validate inert behavior notes and reproduce pinned source-line references; optionally run a YARA text-fixture exercise | [Analysis exercises](projects/malware_analysis/README.md) |

To move a saved Zeek case between reviewers, try `python -S -m lab run tcp-reset-text-handoff`.
The [handoff guide](projects/network-defense/tcp-reset-review/ZEEK_CASE_HANDOFF.md)
shows how one pinned file carries the exact originals, reproduces the case and
exports the minimized review table without unpacking those originals. It also
shows how to trace one finding to its exact saved row.

The [detailed workflow reference](docs/local-workflows.md) preserves the existing
commands, expected results and retained-evidence links. Each project guide explains
its input contract, tests and limits. Existing script/module commands still work.

For a byte-bound handoff of a saved Suricata or Zeek JSONL file, use the
[original JSONL review](projects/detection-engineering/event-normalizer/README.md#hand-off-an-exact-saved-json-lines-file).
It checks the exact input and report digests and replays all findings.

The same review can [trace one exact finding record](projects/detection-engineering/event-normalizer/README.md#trace-one-reproduced-finding-line)
without copying unrelated records from a mixed capture.

For saved Suricata/Zeek JSON Lines, the event normalizer's `--output` command now
replaces a file only after the complete input succeeds. A malformed tail preserves
the prior complete output. See the [file and streaming behavior](projects/detection-engineering/event-normalizer/README.md#normalize-json-lines)
before using shell redirection, which can still retain a partial streaming prefix.

## Review saved compressed security events

Run `python -m lab run gzip-events` for a complete synthetic JSONL exercise with no
package installation or service. It normalizes a gzip file, correlates four saved
Zeek records into one candidate, and reproduces all four evidence references from
the compressed original. A deliberately damaged checksum rejects in all three
commands while preserving the previous normalized file.

The [JSONL commands](projects/detection-engineering/event-normalizer/README.md#read-saved-gzip-json-lines)
also accept your owned or authorized plain/gzip Suricata and Zeek JSONL files.
Compression is detected from bytes. References name decompressed JSONL lines and
canonical parsed-event digests, not compressed-byte identity or source authenticity.
This does not run a sensor or establish malicious activity. File commands now
limit total expanded input to 16 MiB by default; select a reviewed larger budget
with `--max-input-bytes` (up to 1 GiB). Budget rejection preserves a prior normalized
file. Text stdin and stream APIs keep their existing incremental contracts.

To retain a complete correlation report without shell redirection, use
`python -m event_normalizer.correlation_cli INPUT --include-evidence --output REPORT`
from the event-normalizer project with `PYTHONPATH=src`. This replaces a regular
report only after full input validation and successful publication. The gzip
exercise checks that corrupt input preserves both prior normalized and correlation
files. Follow the [retained report example](projects/detection-engineering/event-normalizer/README.md#correlate-repeated-attempts)
for private temporary paths and input/output alias limits.

To measure the complete saved-file workflow on generated events, use the
[plain/gzip cost benchmark](projects/detection-engineering/event-normalizer/docs/FILE_COSTS.md).
It verifies complete output parity and separates command timings from whole-process
peak memory. The measurements do not change file budgets or establish sensor capacity.
The same workflow supports fixed Zeek and nested Suricata EVE fixtures; input sizes
and workload identity remain explicit rather than treating all events as equal cost.

To read inert malware-analysis claims beside their pinned original text lines, run
`python -m projects.malware_analysis.note_review_page demo`. The
[private note-page guide](projects/malware_analysis/NOTE_REVIEW_PAGE.md) shows complete
creation and recipient reproduction. To retain a supplied explanation for an exact
claim/reference revision, try `python -m projects.malware_analysis.note_responses demo`
and follow the [response workflow](projects/malware_analysis/NOTE_RESPONSES.md).
Missing references and unreviewed claims remain visible. No sample is opened, and a
selected quote or reviewer disposition does not prove behavior or semantic support.

For a received saved-osquery host review, use the [recipient replay command](projects/asset-intelligence/asset-identity-review/OSQUERY_RECIPIENT.md).
It checks the independent report, context, raw export and ordered peer pins, then
reproduces every field and original-row reference. `python -S -m lab run osquery-hosts`
now exercises both legacy creation and recipient replay, including rejection of a
repinned lineage edit. Source authentication and physical identity remain unverified.

## Try another bundled exercise

To check a saved consent-required host journal against independently selected state,
run `python -m lab run host-history-checkpoint` with the optional signing dependency
described in the [checkpoint guide](projects/asset-intelligence/asset-identity-review/HOST_HISTORY_CHECKPOINT.md).
The temporary native exercise completes a transfer and rejects an older valid copy
against the later checkpoint pin. This checks exact logical history, not current
policy freshness, enrolled database identity or operational asset ownership.

For a saved native Zeek text `conn.log`, including gzip, run
`python projects/network-defense/tcp-reset-review/zeek_text_review.py demo`. The
[text reset-review guide](projects/network-defense/tcp-reset-review/ZEEK_TEXT.md)
shows private retention and complete reproduction, with original text-line evidence
kept separate from derived JSON Lines references.

For the same original log with saved application and capture-loss claims, run
`python -m lab run tcp-reset-text-case`. The
[original-text case guide](projects/network-defense/tcp-reset-review/ZEEK_TEXT_CASE.md)
reproduces the complete combined review and maps every selected connection back to
its decompressed text line, without retaining a converted JSONL file.

```bash
python -m lab list --format json
python -m lab run arp-compare
python -m lab run malware-notes
python -m lab run zeek-review
python -m lab run mixed-jsonl-review
python -m lab run dns-sources
python -m lab run asset-identity
python -m lab run osquery-hosts
python -m lab run tcp-reset-context
python -m lab run tcp-reset-quality
python -m lab run tcp-reset-case
```

The catalog contains 29 fixed exercises. The first sixteen use only the standard
library. `arp-compare` returns `arp_comparison_exercise_passed` and reproduces both
saved synthetic input sets. `malware-notes` returns `report_type: behavior-note-coverage`
with two claimed observations and one unlinked observation. It opens no sample.
Neither result establishes malicious activity.
`tcp-reset-context` preserves one reset finding while matching two connections to
supplied application claims and leaving one connection's context missing. Its
[context workflow](projects/network-defense/tcp-reset-review/APPLICATION_CONTEXT.md)
retains both original pins and row references. It does not suppress findings or
establish reset cause, application honesty or malicious activity.

`tcp-reset-quality` keeps the same finding and shows one reset connection with a
reported gap/loss interval, one with a no-ACK interval and one without a supplied
measurement. The [capture-quality guide](projects/network-defense/tcp-reset-review/CAPTURE_QUALITY.md)
explains private retention and complete replay. Timestamp coverage is not proof of
sensor association, capture completeness or reset cause.

`tcp-reset-case` reproduces application and capture claims against one pinned
connection export and joins their original references per finding connection.
The [combined case guide](projects/network-defense/tcp-reset-review/EVIDENCE_CASE.md)
shows private retention and complete replay. All findings and missing states remain
visible. Joining claims does not establish independent corroboration or clock alignment.

For table review of that combined case, run
`python projects/network-defense/tcp-reset-review/evidence_case_table.py demo`.
Its [private CSV workflow](projects/network-defense/tcp-reset-review/EVIDENCE_CASE.md#review-finding-connections-in-a-private-table)
reproduces every case field first, then exports original line/record references,
application claims and capture signals with missing evidence explicit. Addresses
and UIDs are omitted, and no finding is suppressed.

`asset-identity` reviews two mock sources: seven supplied host records become six
review groups, with one matching group and one unresolved identifier component.
The [identity review guide](projects/asset-intelligence/asset-identity-review/README.md)
includes complete private-output commands, exact scope/schema and source-trust limits.
Its [CSV export](projects/asset-intelligence/asset-identity-review/README.md#export-groups-for-table-review)
keeps one row per group, unresolved conflicts and original-row lineage for table review.
Use the [source-constrained workflow](projects/asset-intelligence/asset-identity-review/SOURCE_REQUIREMENTS.md)
to require reviewed original bytes, identifier-kind grants and collection-time bounds
before grouping. This does not authenticate a collector or accept asset ownership.
The separate [per-source signature review](projects/asset-intelligence/asset-identity-review/SOURCE_AUTH.md)
checks an independently enrolled key for every expected source before the same
grant checks and grouping. It authenticates key claims, not source truth or ownership.
Its read-only recipient command reproduces the complete received report against the
originals, independent pins and separately selected review instant. It does not
establish current policy or enrollment freshness.
Run its temporary signed creation/receipt exercise with `python -m lab run asset-source-auth`
after installing the guide's optional authentication dependency.
To try the complete file-based signing, bundle, review and recipient flow, run
`python projects/asset-intelligence/asset-identity-review/demo_source_claims.py`.
It uses temporary keys and leaves no retained files. The
[claim preparation guide](projects/asset-intelligence/asset-identity-review/SOURCE_CLAIMS.md)
shows commands for separately enrolled local keys; no custom signing script is needed.
To select and advance a recipient's signed source policy, run
`python projects/asset-intelligence/asset-identity-review/demo_source_policy_state.py`.
The [policy selection guide](projects/asset-intelligence/asset-identity-review/SOURCE_POLICY_STATE.md)
explains local rollback detection against a retained state pin, expiry refresh and
state-aware review. It does not establish globally latest policy or source truth.
For a local issuer handover, run
`python projects/asset-intelligence/asset-identity-review/source_issuer_rotation.py demo`.
The [handover guide](projects/asset-intelligence/asset-identity-review/SOURCE_ISSUER_ROTATION.md)
requires old-key authorization and a new-key successor before replacing the selected
head. Independent checkpoint delivery and compromised-root recovery remain unfinished.

To add an enrolled team's signed review responsibility without hiding unresolved
host groups, run `python -m lab run host-responsibility`. The
[host responsibility guide](projects/asset-intelligence/asset-identity-review/HOST_RESPONSIBILITY.md)
reproduces all source claims before verifying an exact group-scoped acceptance.
Its temporary exercise accepts one of six groups and retains five pending or
blocked groups. It does not establish asset ownership or exclusive assignment.
For a retained exact-review assignment and operator-selected successor, run
`python -m lab run host-assignment`. The [local journal guide](projects/asset-intelligence/asset-identity-review/HOST_ASSIGNMENT.md)
covers signed reproduction, atomic predecessor checks, retries and transfer limits.
Copied or rolled-back journals do not establish global exclusivity.
For a separate consent-required journal, run `python -m lab run host-transfer`.
The [transfer guide](projects/asset-intelligence/asset-identity-review/HOST_TRANSFER.md)
shows old-owner authorization bound to the exact successor acceptance. Unsigned
replacement rejects; this does not establish human identity or global ownership.
To carry that version-2 flow through actual local files, run
`python projects/asset-intelligence/asset-identity-review/host_transfer_cli.py demo`.
The [file-based commands](projects/asset-intelligence/asset-identity-review/HOST_TRANSFER.md#use-local-files-without-a-custom-python-script)
cover candidate review, private-key signing, application and inspection without a custom script.

`osquery-hosts` reviews two saved native-format host rows with a peer source under
a separately pinned context: four records, three groups and one matched UUID claim.
The [saved-export guide](projects/asset-intelligence/asset-identity-review/OSQUERY_REVIEW.md)
explains original-byte lineage and why a UUID match is not physical identity proof.

`zeek-review` reports four imported events, one correlation candidate and original
text lines 8 to 11 from a synthetic gzip connection log. It reproduces the complete
review against the exact original bytes without retaining an intermediate JSONL
file. See the [original-log review guide](projects/detection-engineering/event-normalizer/README.md#review-an-original-text-log-in-one-workflow)
for private retained commands and evidence limits.

`mixed-jsonl-review` creates and replays a private review over one original gzip
file. It reads five events and traces one Zeek finding to lines 1, 4, 5 and 6.
The Suricata alert at line 2 is read but does not contribute to the Zeek rule.
The recipient summary reports four parsed Zeek events and one Suricata event.
An equivalent gzip repack is rejected. See [exact JSONL replay](projects/detection-engineering/event-normalizer/README.md#hand-off-an-exact-saved-json-lines-file).

`dns-sources` groups aligned saved DNS address claims, preserves conflicting sets
and missing observations, and flags byte-identical inputs. It does not count copies
as independent corroboration. It also reproduces the complete report under separate
original-byte pins and rejects a changed original. See the
[source-review and recipient guide](projects/asset-intelligence/dns-review/SOURCE_REVIEW.md).
The same exercise now exports four temporary recipient CSV rows, one per status,
and rejects a filtered report even after its supplied digest is updated. Expect
`recipient_table_rows: 4`, `repinned_filtered_report: rejected` and
`existing_table_preserved: true`. It retains no output files. Use the guide's
`--table-output` command with your independently selected originals and pins when
you need a private retained table. Rows carry report references and counts, without
hostnames or addresses. This is complete replay under the current implementation,
not source authentication or independent corroboration.

The eight DNS signature exercises require the listed optional PyNaCl dependency:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r projects/asset-intelligence/dns-review/requirements-auth.txt
python -m lab run dns-recipient
```

Expect `authorized_handoff_exercise_passed`. These exercises use temporary local
keys, fixed fixture instants and synthetic logs. They authenticate enrolled key
claims, not human identity, source truth, accepted ownership or remediation.
Listing/help never imports a project or installs dependencies. `run` accepts only
catalog names, with no external input paths, output paths or forwarded arguments.
It uses the active Python interpreter and the checkout root, and propagates the
exercise's exit status. It is a convenience launcher, not a sandbox or installer.
The catalog is a starting subset, not every project command.

## Status and validation

The [ordered roadmap](docs/ROADMAP.md) tracks completed behavior and unfinished
milestones. Live sensor validation, general cross-source asset identity, trusted
key/policy distribution and accepted asset ownership remain unfinished. An absent
observation is not proof that an asset was deleted or a finding resolved.

```bash
python -m unittest discover -s tests -v
python -m unittest discover -s projects/detection-engineering/event-normalizer/tests -v
```

Root tests exercise catalog dispatch and real bundled workflows. Optional signing
coverage needs PyNaCl. Project suites have their own prerequisites; native OPA and
YARA validation require their respective binaries. Skips do not establish execution.
Use only owned, synthetic or explicitly authorized data. Keep credentials, private
logs and live malware outside Git. See [contribution instructions](AGENTS.md) and
[repository strategy](docs/decisions/0001-repository-strategy.md).
