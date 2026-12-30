# Detailed local workflows

Run commands from the repository root. Start with [the short project overview](../README.md) or
`python -m lab list` to choose a bundled exercise. This reference preserves the
existing retained-file commands and their boundaries. For saved JSONL or Zeek text
logs, start with the [root telemetry command](saved-telemetry.md); its private reports
remain compatible with the detailed event-normalizer workflows.

For a shorter selection, run:

```bash
python -m lab list --area network-defense --dependencies standard-library
```

This lists six bundled network exercises. Use `--dependencies optional` for declared extra requirements and
`--format json` for the same filtered rows. Area choices come from the catalog's
trusted project entry points, including `malware-analysis` for its module commands.
Filters preserve catalog order and may return no matches with exit 0. They do not
inspect installations, import exercises or run services. Use `explain NAME` to read
the selected command and guide before running it. Prepared with Codex assistance.

Python tools for turning security telemetry, authorization decisions, and analysis
notes into evidence another engineer can reproduce and review.

This repository reimplements and extends prior coursework and lab work. Examples use
synthetic data and run locally. It does not deploy cloud resources or run malware.

## Choose a working project

To retain and reproduce an offline cloud-security case using only the standard library:

```bash
python -S projects/cloud-security/aws-cost-plan/demo_cloudtrail_archive.py
```

Expect `cloudtrail_archive_exercise_passed`, `originals_removed: true`, four unique
events and three rejected negative cases. The temporary synthetic exercise keeps
the exact case, plain/gzip originals and matching model source in one private
archive, then restores three exact evidence files after removing the separate
originals and reproduces the restored case. Expect `exact_bytes_restored: true` and
`restored_code_files: 0`. See the
[CloudTrail archive guide](../projects/cloud-security/aws-cost-plan/docs/cloudtrail-archive.md).
It never executes archived code, contacts AWS or claims containment and recovery.

| Project | What you can run | Guide |
| --- | --- | --- |
| Detection engineering | Normalize Suricata and Zeek events, correlate connections, attach conservative ATT&CK candidates | [Event normalizer](../projects/detection-engineering/event-normalizer/README.md) |
| Zero Trust | Verify signed requests, reject replay, evaluate policy fixtures, inspect hash-linked audit records | [Aegis threat model](../projects/zero-trust/aegis-threat-model/README.md) |
| Cloud security | Review offline IAM, CloudFormation, and Terraform plan policies, triage synthetic CloudTrail events, validate cost plans | [AWS security tools](../projects/cloud-security/aws-cost-plan/README.md) |
| Asset intelligence | Compare explicitly scoped saved DNS observations and retain source-row references | [Scoped DNS review](../projects/asset-intelligence/dns-review/README.md) |
| Network defense | Review saved ARP changes and compare original-input reviews with preserved evidence references | [Offline ARP consistency review](../projects/network-defense/arp-consistency/README.md) |
| TCP reset triage | Find repeated reset-state observations in one saved Zeek JSON connection log, with original-line evidence | [Offline TCP reset review](../projects/network-defense/tcp-reset-review/README.md) |
| Malware analysis | Validate inert behavior reports and run a pinned YARA training exercise | [Analysis exercises](../projects/malware_analysis/README.md) |

To compare two saved ARP input sets without services or dependencies:

```bash
python -S projects/network-defense/arp-consistency/demo_comparison.py
```

Expect `arp_comparison_exercise_passed`, one added transition, one changed evidence
reference and four rejected negative cases. The
[comparison workflow](../projects/network-defense/arp-consistency/README.md#compare-two-saved-reviews)
can enforce an independent inventory of expected source files, retains both sides' original-line references and reproduces the complete comparison
under an independently supplied digest. The [neighbor receipt walkthrough](../projects/network-defense/arp-consistency/README.md#replay-a-saved-neighbor-import-during-comparison)
checks the original Linux snapshots and can locate the source rows for a verified transition.
The examples use synthetic metadata and private
temporary files. Not observed does not mean resolved; no network traffic is sent.

Already have a saved DNS workflow report? The [reproduction command](../projects/asset-intelligence/dns-review/README.md#verify-a-retained-workflow)
checks every receipt, snapshot, finding and optional review layer against the original
local inputs before you use the report as an analyst handoff. A separately supplied
[recipient requirements file](../projects/asset-intelligence/dns-review/README.md#require-independent-handoff-layers)
can also require a particular address family and review layers. Version 2 can
require explicit risk facts and team-response claims for every reproduced finding.
For a handoff that also requires recipient approval, the [signed-requirements guide](../projects/asset-intelligence/dns-review/README.md#verify-recipient-signed-requirements)
uses a locally pinned Ed25519 public key and expiring, context-bound approval.
Try its synthetic, temporary-key walkthrough from this repository root:

```bash
python -m pip install -r projects/asset-intelligence/dns-review/requirements-auth.txt
python projects/asset-intelligence/dns-review/demo_authorized_handoff.py
```

Expect `authorized_handoff_exercise_passed`, one finding and four rejected negative
cases. This uses real local signature verification and a fixed fixture instant. It
does not enroll a real recipient, authenticate source logs or establish reviewer identity.
Only this optional signature workflow needs PyNaCl; the existing DNS commands remain
standard-library tools.

To also require reviewer authority for every finding, run the separate
[reviewer-signature exercise](../projects/asset-intelligence/dns-review/README.md#require-finding-scoped-reviewer-authority):

```bash
python projects/asset-intelligence/dns-review/demo_reviewer_handoff.py
```

After the optional dependency install above, expect `reviewer_handoff_exercise_passed`,
one finding, two verified role attestations and four rejected negative cases. The
complete temporary workflow uses separate ephemeral recipient, risk and team keys,
native Ed25519, synthetic saved logs and unchanged inputs. No private key is written
to disk. Recipient requirements alone do not bind the supplied risk or team claims;
this additional verifier requires finding/role grants, exact review-record signatures
and a separately trusted reviewer-policy digest. It authenticates enrolled keys,
not human identities, source truth, accepted asset ownership or remediation.

To explicitly accept responsibility for reviewing one exact finding revision:

```bash
python projects/asset-intelligence/dns-review/demo_responsibility.py
```

Expect `dns_responsibility_exercise_passed`, one accepted review task and three
rejected negative cases. This adds a separate signature purpose and independently
pinned finding/team authority after the complete handoff checks. The
[responsibility guide](../projects/asset-intelligence/dns-review/RESPONSIBILITY.md)
shows private receipt retention and time/trust limits. A receipt does not establish
asset ownership, an exclusive assignment, human identity or remediation approval.

To serialize fully verified DNS review acceptances in one private local journal:

```bash
python projects/asset-intelligence/dns-review/demo_assignment_journal.py
```

After the optional PyNaCl install above, expect `dns_assignment_journal_exercise_passed`,
two events for one task and three rejected negative cases. The
[local journal guide](../projects/asset-intelligence/dns-review/RESPONSIBILITY.md#serialize-acceptances-in-one-private-local-journal)
explains conflicting acceptances, exact predecessors, expiry and conservative policy
replacement. Native signatures and SQLite run locally. Summary eligibility requires
full evidence verification before reliance; this is not global ownership or remediation.

To voluntarily release a DNS review task before expiry and verify a successor:

```bash
python projects/asset-intelligence/dns-review/demo_assignment_lifecycle.py
```

Expect `dns_assignment_lifecycle_exercise_passed`, two acceptance events, one release
and three rejected negative cases. The [version-2 lifecycle guide](../projects/asset-intelligence/dns-review/ASSIGNMENT_LIFECYCLE.md)
shows private commands and same-key release authority. Native signatures and SQLite
keep fresh acceptance distinct from release. Version-1 stores/checkpoints remain
separate. Administrative transfer remains unfinished. To pin both version-2 tables:

```bash
python projects/asset-intelligence/dns-review/demo_lifecycle_checkpoint.py
```

Expect `dns_lifecycle_checkpoint_exercise_passed`, one acceptance, one release and
two rejected negative cases. A release-only rollback is detected against the current
independent pin, while an old journal and its own stale pin can still match. The
[version-2 checkpoint guide](../projects/asset-intelligence/dns-review/JOURNAL_CHECKPOINT.md#checkpoint-a-version-2-lifecycle-journal)
shows retained commands and explains why pin freshness remains external.

To detect rollback relative to a separately retained version-1 journal checkpoint:

```bash
python projects/asset-intelligence/dns-review/demo_journal_checkpoint.py
```

Expect `dns_journal_checkpoint_exercise_passed`, a two-event checkpoint and detection
of a restored one-event backup, with three rejected negative cases. The native
signature/SQLite exercise also shows that an old journal and its own stale pin can
still match. The [checkpoint guide](../projects/asset-intelligence/dns-review/JOURNAL_CHECKPOINT.md)
explains retained commands, exact-state equality and independent pin trust. This
does not establish current authority, physical journal identity or global ownership.


To distinguish separately initialized local journals before checking their history:

```bash
python projects/asset-intelligence/dns-review/demo_journal_enrollment.py
```

Expect `dns_journal_enrollment_exercise_passed`, one acceptance, one release and
four rejected negative cases. The separate version-3 store persists a random ID,
requires independently pinned enrollment for lifecycle operations, and checkpoints
identity plus both logical tables. The [journal enrollment guide](../projects/asset-intelligence/dns-review/JOURNAL_ENROLLMENT.md)
shows private setup and retained commands. Copies retain their identity; this does
not authenticate a collector, distribute fresh pins or establish global exclusivity.

## Try it in two minutes

For a network-defense exercise using only saved synthetic metadata:

```bash
python projects/network-defense/tcp-reset-review/tcp_reset_review.py \
  projects/network-defense/tcp-reset-review/examples/connections.jsonl --scope synthetic
```

Expect six records and one responder-service `RSTR` finding with three connections,
linking original lines 1, 3 and 5. Rejections and partial reset states stay separate.
This is an offline review signal, not evidence of reset injection or malicious activity.
The [project guide](../projects/network-defense/tcp-reset-review/README.md) explains
input bounds, sliding windows, private retention and what the report does not prove.

For a saved report, the [reproduction command](../projects/network-defense/tcp-reset-review/README.md#reproduce-a-retained-report)
checks all fields against the original log and independently supplied scope/window
requirements. It returns counts and digests without addresses or connection IDs.

Use Python 3.11 or newer. From the repository root, normalize the included mixed
Suricata and Zeek fixture with the standard library:

```bash
PYTHONPATH=projects/detection-engineering/event-normalizer/src python -m event_normalizer \
  projects/detection-engineering/event-normalizer/tests/fixtures/mixed_events.jsonl
```

The command writes two JSON Lines records. The first has `source: suricata`,
`protocol: TCP`, and `dest_port: 443`. The second has `source: zeek`,
`protocol: udp`, and `dest_port: 53`. Each retains its original record in `raw`.

Correlate a synthetic batch into an investigation report:

```bash
PYTHONPATH=projects/detection-engineering/event-normalizer/src python -m event_normalizer.correlation_cli \
  projects/detection-engineering/event-normalizer/tests/fixtures/repeated_attempts.jsonl
```

Expect four events and one medium-confidence T1046 candidate. This is a local
connection-pattern review, not proof of scanning or compromise. The command bounds
batch size and emits no success report when any input line is invalid.
Add `--include-evidence` for report version 2 with the supporting input line
numbers and canonical event digests. Retain the original file to review those lines;
digests do not authenticate the source.

Review a saved version 2 report against its retained input with
`python -m event_normalizer.evidence_verify INPUT.jsonl REPORT.json` and the same
`PYTHONPATH` above. The verifier recomputes findings and all references, not just
digests. See the project guide for the complete save-and-verify example.

Have a saved tab-separated Zeek `conn.log` instead of JSON? The
[text-log import guide](../projects/detection-engineering/event-normalizer/README.md#import-a-zeek-text-connection-log)
shows how to convert its declared connection fields into the same local pipeline.

Validate a synthetic behavior report without installing or running a sample:

```bash
python projects/malware_analysis/report_validator.py \
  projects/malware_analysis/examples/synthetic-behavior-report-v2.json
```

For a private review of phase and ATT&CK-link coverage, use
`python -m projects.malware_analysis.report_summary projects/malware_analysis/examples/synthetic-behavior-report-v2.json`.
Expect two claimed static observations and one unlinked observation. No sample is opened.

For several saved CloudTrail exports, the [collection quickstart](../projects/cloud-security/aws-cost-plan/docs/cloudtrail-collection.md)
produces one private account-scoped case with source references, triage and login
correlation. Its two-file synthetic example deduplicates five supplied records into
four unique events and one login candidate. Conflicting copies fail; no AWS calls
or response actions occur. The [recipient reproduction guide](../projects/cloud-security/aws-cost-plan/docs/cloudtrail-collection.md#reproduce-a-retained-case-as-the-recipient)
checks every retained field against original ordered files and independently supplied
review settings before returning a minimized unsigned summary.

Already have a local CloudTrail `Records` JSON or gzip export? The
[native-file import guide](../projects/cloud-security/aws-cost-plan/README.md#import-a-local-cloudtrail-records-file)
converts it to private JSON Lines for triage and response planning without contacting AWS.
The [logging-outcome example](../projects/cloud-security/aws-cost-plan/README.md)
also distinguishes failed logging-change attempts from events with no recorded error.

Review supported IAM policy resources from an already saved Terraform plan with:

```bash
PYTHONPATH=projects/cloud-security/aws-cost-plan/src \
  python -m aws_cost_plan.terraform_iam_cli \
  projects/cloud-security/aws-cost-plan/examples/terraform-plan-iam.json
```

The synthetic plan returns no findings. This local subset review does not approve a
plan or calculate effective permissions. Real `terraform show -json` output may contain
sensitive values, so keep it private and outside Git.

Review a saved synthetic ARP observation batch without capturing traffic:

```bash
python projects/network-defense/arp-consistency/arp_consistency.py \
  projects/network-defense/arp-consistency/examples/arp-observations.jsonl
```

Expect three observations and one medium-confidence IP-to-MAC mapping change. This is
a consistency signal, not proof of ARP spoofing or compromise. The project guide also
shows optional reconciliation against separately retained synthetic DHCP lease and
switch forwarding-table evidence, including saved port-move comparison and a reviewed
expected-port policy.
For already saved Linux IPv4 neighbor JSON, the project guide also shows a
[snapshot import](../projects/network-defense/arp-consistency/README.md#import-saved-linux-neighbor-snapshots)
that feeds this reviewer without manually rewriting observations.
An optional retained import receipt binds original snapshot bytes and row references
to the generated observations before publishing a verified import.

Review changes between two inert malware-analysis reports without running a sample:

```bash
python -m projects.malware_analysis.report_diff \
  projects/malware_analysis/examples/synthetic-behavior-report-v1.json \
  projects/malware_analysis/examples/synthetic-behavior-report-v2.json
```

The included reports claim the same sample and observations. Expect no observation
changes and `attack_mappings.status: not_comparable`: version 1 did not record that
collection. For two version 2 reports, the tool also identifies mappings that need
review because their linked observations changed. See the
[comparison contract](../projects/malware_analysis/README.md#compare-analysis-revisions).

Start a scoped asset-inventory review from two supplied DNS observation snapshots:

```bash
python projects/asset-intelligence/dns-review/dns_review.py \
  projects/asset-intelligence/dns-review/examples/before.json \
  projects/asset-intelligence/dns-review/examples/after.json \
  --scope projects/asset-intelligence/dns-review/examples/scope.json
```

Expect one changed hostname, one first observation, and one missing current observation.
A missing row is not a deleted asset or failed DNS answer. This fixture-only input
contract sends no queries; its [guide](../projects/asset-intelligence/dns-review/README.md)
documents scope, source references, privacy, and the remaining assessment work.

The [DNS policy review](../projects/asset-intelligence/dns-review/README.md#review-expected-addresses-and-route-a-mismatch)
also compares supplied observations with reviewed address expectations and team
routing. Its fixture produces one mismatch for review, with source-row and rule
references. Missing observations and absent rules remain unassessed; no risk score,
accepted ownership, or remediation is inferred.

## Validate a project

```bash
python -m unittest discover -s projects/detection-engineering/event-normalizer/tests -v
python -m unittest discover -s projects/malware_analysis/tests -v
```

The Aegis Ed25519 exercises require `cryptography`, declared in their project package.
Native policy mode is now validated against OPA 1.21.2; see the
[reproduction guide](../projects/zero-trust/aegis-threat-model/docs/OPA_VALIDATION.md).
Real OPA conformance and YARA execution require
their respective binaries. A skipped integration test does not establish tool execution.
Each project guide documents its setup, interfaces, and limitations.

## What is still unfinished

The [offline account-response runbook](../projects/cloud-security/aws-cost-plan/docs/account-response.md)
walks through the supplied CloudTrail findings, timeline review, proposed containment,
and recovery handoff. Its commands make no AWS API calls; live response remains outside
the validated lab scope.
The runbook also includes a runnable handoff exporter with an input digest and
line-linked timeline. Its output keeps containment and recovery explicitly unverified.

The [ordered roadmap](../docs/ROADMAP.md) records local OPA conformance and tracks live validation of
response procedures, and additional isolated network labs. OSINT and broader network-defense
tracks remain planned extensions. Fixture detections and
analyst confidence fields do not prove compromise or attribution.

Use only owned, synthetic, or explicitly authorized data. Keep credentials and live
malware out of Git. Submit a PR with a reproducible example and relevant validation.
See [AGENTS.md](../AGENTS.md) and [repository strategy](../docs/decisions/0001-repository-strategy.md).
Implementation has been extended with assistant support.

Saved Zeek DNS JSON can now feed the scoped asset-intelligence comparison without
handwritten snapshot conversion. A [single workflow command](../projects/asset-intelligence/dns-review/README.md#run-the-saved-log-policy-workflow-in-one-command)
retains both import receipts, snapshots and the policy review in one private report. See the [DNS import quickstart](../projects/asset-intelligence/dns-review/README.md#import-a-saved-zeek-dns-log)
for its explicit A/AAAA selection, latest-response rules and coverage limits.

The [DNS risk-review option](../projects/asset-intelligence/dns-review/README.md#add-explicit-risk-review-facts)
adds explicit impact, exposure and change-authorization facts to current mismatch
findings. Missing facts stay unassessed; scores remain explainable lab triage.

The saved DNS workflow also accepts explicit [team response claims](../projects/asset-intelligence/dns-review/README.md#record-an-explicit-team-response).
Responses bind the exact policy/finding/observation revision. Missing responses stay
pending; a supplied acceptance claim does not authenticate a team or establish ownership.
An optional [review queue](../projects/asset-intelligence/dns-review/README.md#prioritize-the-next-local-review)
orders explicit risk bands and suggests the next review step while keeping missing
assessment facts separate from low scores. It performs no remediation.
