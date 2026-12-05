# Accept responsibility for a reviewed host group

The host review groups signed source claims but does not say which enrolled team
accepted the resulting review task. This workflow adds a separate owner-key
acceptance purpose and a complete responsibility roster. Unresolved identities
stay blocked. It does not establish real asset ownership or perform remediation.
Prepared with Codex assistance.

## Run the complete temporary workflow

From the repository root on POSIX with Python 3.11 or newer:

```bash
python -m pip install -r projects/asset-intelligence/dns-review/requirements-auth.txt
python -m lab run host-responsibility
```

Expect `host_responsibility_exercise_passed`, `group_count: 6`,
`accepted_group_count: 1`, `pending_or_blocked_group_count: 5`,
`unresolved_group_count: 2`, and `received_report_reproduced: true`.
The demo creates ephemeral source and owner keys, verifies every native Ed25519
source signature, reproduces the host review, prepares one group-scoped grant,
signs an owner acceptance through the CLI and reproduces the whole roster.
Files and seeds are temporary. No collector, account, ticket or asset is contacted.

## Retain an owned or authorized review

First prepare the complete originals, requirements, source enrollment and signed
bundle using the [source-claim guide](SOURCE_CLAIMS.md). Reuse its independent pins,
scope, namespace and separately selected `--at` instant on every command below.
Keep all outputs outside Git in a private directory. Inspect candidate references:

```bash
python projects/asset-intelligence/asset-identity-review/host_responsibility.py inspect \
  cloud.json endpoint.json --requirements requirements.json --authority sources.json \
  --bundle source-bundle.json --expected-requirements-sha256 "$REQUIREMENTS_SHA256" \
  --expected-authority-sha256 "$SOURCE_AUTHORITY_SHA256" \
  --expected-bundle-sha256 "$SOURCE_BUNDLE_SHA256" --scope authorized \
  --namespace owned-hosts --at "$REVIEW_AT" --output candidates.json
```

This private candidate file contains `source_review_sha256`, exact `group_id` and
`group_sha256` values and source-row references. The review digest includes the
selected source review instant. Recheck source truth and organizational authority
independently before enrolling an owner key; this utility does not enroll a person
or decide who should own a group.

The independently retained owner-policy JSON has exactly `schema_version: 1`,
`scope`, `namespace`, `audience`, `source_review_sha256`,
`maximum_validity_seconds` (1 to 86400) and a `grants` list. Each grant has
`group_id`, `group_sha256`, `owner_id`, `key_id`, `public_key_b64`, `status`
(`active` or `revoked`), `not_before` and `not_after`. Owner/key/audience labels use
the existing 3 to 64 character lowercase label grammar. Public keys are canonical
base64-encoded 32-byte Ed25519 keys. Grants bind one exact reproduced group and
one owner key. Duplicate group grants or ambiguous owner-key bindings reject.
The temporary demo is a complete generated schema example, not enrollment evidence.

Only conflict-free matched groups with claims from at least two distinct supplied
source IDs are eligible. Distinct IDs/keys do not prove collector independence.
Single-source records and records without strong IDs cannot be accepted through
this profile. Conflicting components remain separate and blocked.

For the owner, run `claim` with the same source/context options as `inspect`, plus:

```bash
--policy owners.json --expected-policy-sha256 "$OWNER_POLICY_SHA256" \
--audience host-triage --group-id "$GROUP_ID" --seed-file /private/owner.seed \
--issued-at "$ISSUED_AT" --expires-at "$EXPIRES_AT" --output acceptance.json
```

Use an independently selected raw 32-byte seed outside Git, owned and single-link
with mode 0400 or 0600. Public context, group eligibility and validity are checked
before CLI seed loading. The seed is never printed or exported. Acceptance binds
the exact review, full group digest, policy, audience, owner/key and validity interval
under the separate `lab-host-review-responsibility-v1` signature domain.

Put zero or more complete acceptance objects in
`{"schema_version":1,"claims":[...]}` and retain the exact bundle digest separately.
An empty list is valid and preserves every pending/blocked group. Run `review` with
the same source/context/policy/audience options, `--claims acceptances.json`,
`--expected-claims-sha256 "$ACCEPTANCES_SHA256"` and `--output roster.json`.
Run `verify` with those same options and `--expected-report-sha256 "$ROSTER_SHA256"`
to reproduce all roster fields from originals. Use `COMMAND --help` for exact flags.
The inspection, claim, review and verify CLIs are all exercised by the demo.

All supplied acceptances must pass. Duplicate/unknown groups, tampering, wrong
purpose, mismatched policy/review/audience, revoked keys and invalid windows reject
the entire roster. Missing grants are `pending_owner_enrollment`; inactive grants
are `blocked_owner_grant_inactive`. Eligible active grants without an acceptance
remain `pending_owner_acceptance`. Conflicting IDs and missing corroboration stay
visible. No row disappears merely because it lacks an acceptance.

Inputs have the existing source-review bounds. Owner policy/bundle are each at most
1 MiB with at most 1000 grants/claims; private outputs at most 16 MiB. Publication
uses mode 0600 without overwrite and fixed errors omit paths/values. Reports retain
owner labels, group digests and source references; they remain sensitive.

This is stateless responsibility for one exact selected review and instant.
Changing the review instant requires fresh review-bound policy/claims. Repeated
review of identical evidence is allowed. No exclusive assignment, current policy
freshness, persistent replay protection, human identity, accepted operational asset
identity, legal ownership or remediation is verified. Do not use it as a live CMDB.
The separate [local assignment journal](HOST_ASSIGNMENT.md) now retains fully
reproduced acceptances and operator-selected policy replacements with exact
predecessors. It does not verify an old owner's release or global exclusivity.
Next: independently reviewed ownership authority and explicit release/transfer
authorization before operational ownership or remediation decisions.
