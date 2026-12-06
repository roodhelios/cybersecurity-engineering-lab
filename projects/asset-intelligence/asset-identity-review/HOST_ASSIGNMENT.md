# Retain an assignment for one exact host review

The signed responsibility roster is stateless. Two valid rosters under different
selected owner policies do not establish which one a local operator retained.
This separate native SQLite journal records a predecessor-bound assignment for one
exact review group. A transfer requires a different independently selected policy
and a new enrolled owner/key acceptance. Prepared with Codex assistance.

## Run the complete temporary exercise

From the repository root on POSIX with Python 3.11 or newer:

```bash
python -m pip install -r projects/asset-intelligence/dns-review/requirements-auth.txt
python -m lab run host-assignment
```

Expect `host_assignment_exercise_passed`, `event_count: 2`, `assignment_count: 1`,
`retained_revision: 2`, `idempotent_retry: true`, `stale_predecessor_rejected: true`
and `pending_or_blocked_group_count: 5`. The temporary native Ed25519/SQLite demo
verifies source and owner signatures, assigns the matched group to platform-team,
then records a selected response-team successor and reopens its history. The other
five groups remain pending or blocked in the reproduced roster. No network,
collector, account, ticket, asset or remediation is contacted.

## Record a selected assignment

First follow the [responsibility guide](HOST_RESPONSIBILITY.md) to retain the complete
originals, requirements, source enrollment, signed source bundle, owner policy and
acceptance bundle. Independently select every byte pin, namespace, audience and
review instant again. This command reproduces the entire roster; it never accepts
an incoming roster JSON as authority.

Initialize a new absolute private path outside Git. Its parent must be owned mode
0700. The mode-0600 journal must be a single-link regular file. Existing paths and
SQLite sidecars are preserved:

```bash
python projects/asset-intelligence/asset-identity-review/host_assignment.py init "$JOURNAL"
```

For the first selected assignment, set `EXPECTED_REVISION` to `0` and
`EXPECTED_ASSIGNMENT_SHA256` to exactly 64 zero characters. For later transfers,
use the separately retained prior result's revision and assignment digest:

```bash
python projects/asset-intelligence/asset-identity-review/host_assignment.py apply "$JOURNAL" \
  cloud.json endpoint.json --requirements requirements.json --authority sources.json \
  --bundle source-bundle.json --policy owners.json --claims acceptances.json \
  --expected-requirements-sha256 "$REQUIREMENTS_SHA256" \
  --expected-authority-sha256 "$SOURCE_AUTHORITY_SHA256" \
  --expected-bundle-sha256 "$SOURCE_BUNDLE_SHA256" \
  --expected-policy-sha256 "$OWNER_POLICY_SHA256" \
  --expected-claims-sha256 "$ACCEPTANCES_SHA256" \
  --scope authorized --namespace owned-hosts --at "$REVIEW_AT" --audience host-triage \
  --group-id "$GROUP_ID" --expected-revision "$EXPECTED_REVISION" \
  --expected-assignment-sha256 "$EXPECTED_ASSIGNMENT_SHA256" --output "$NEW_RECEIPT"
```

The selected group must have a fully verified acceptance in that reproduced roster.
Unresolved, uncorroborated or pending groups cannot be assigned. All supplied claims
must pass, even when only one group is selected for recording. Sources and signature
verification retain their existing bounds and trust assumptions.

The journal key is `(scope, namespace, audience, source_review_sha256, group_id)`.
The review digest includes the selected review instant. It is not a persistent
asset ID: a later review or changed instant has a different assignment namespace.
Records bind the full group, enrolled owner/key, policy, acceptance, complete roster,
revision and predecessor digest. Complete canonical history is checked inside one
immediate transaction before appending. Native competing-process tests have one
winner for the same predecessor. Identical current-record retries return
`inserted: false`; older retries after another successor reject.

## Transfer and inspect retained state

Prepare a new independently selected owner policy for the same exact review/group,
with a changed owner or key, and create its fresh owner acceptance using the original
responsibility CLI. Repeat `apply` with the old revision and assignment digest.
A policy edit with the same owner/key is not a transfer. Old acceptance digests
cannot be reused. The operator must review the policy change independently.

This is an operator-directed replacement with the successor's signed acceptance.
Use the separate [consent-required journal](HOST_TRANSFER.md) when the old enrolled
owner must authorize the exact successor. It does not silently upgrade this store.
It does not require or verify the old owner's release, consent or identity. The
predecessor digest is a consistency selection, not proof of human approval.
`owner_release_verified` remains false. Do not describe this as mutual handover.

To inspect a closed or cooperative local journal:

```bash
python projects/asset-intelligence/asset-identity-review/host_assignment.py inspect "$JOURNAL" \
  --output "$NEW_HEADS_REPORT"
```

The private report contains every current exact-review assignment and its digest,
plus the total event count. Labels and evidence digests are sensitive. Inspection
checks schema, SQLite integrity and complete logical links; it does not reverify
historical signatures or certify current owner authority. A receipt describes a
committed transition, not necessarily the latest head at a later inspection.

## Failure and trust limits

The store is bounded to 8 MiB and 1000 events, each canonical record at most 4 KiB.
Reports require new absolute paths in owned mode-0700 directories and are mode0600
without overwrite. Stdout contains status/digests, not owner labels or private paths.
Errors return 2 with fixed diagnostics. A transition commits before output
publication. If publication fails, retain the journal and retry identical inputs
into a new output path, or inspect its head. Do not roll back state to avoid errors.

This is trusted host-owned state, not a hostile-file sandbox, authenticated archive,
encrypted storage or protection from same-user edits. A regression restores an
empty database and accepts the same claim again; another accepts in an independent
copy. Hash links do not prevent rewriting, truncating or restoring history. There
is no global exclusivity, independent checkpoint, writer fencing or power-loss
durability claim. Cooperating processes must select the same retained journal.

The selected review clock, source and owner enrollment, policy freshness and actual
organizational authority remain external. No human identity, real asset ownership
or remediation is verified. Existing DNS journals and stateless host interfaces
are unchanged. Next: a separately reviewed release/transfer authorization purpose
and independently protected journal enrollment/checkpoints before operational use.

```bash
python -m unittest discover -s projects/asset-intelligence/asset-identity-review/tests -v
```
