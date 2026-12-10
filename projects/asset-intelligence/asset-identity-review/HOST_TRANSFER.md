# Require consent for one exact host review transfer

The operator-only assignment journal accepts a selected successor without the old
owner's signature. `ConsentedHostAssignments` is a separate version-2 SQLite profile
that requires both the successor's verified responsibility acceptance and the old
enrolled key's time-bounded authorization. Prepared with Codex assistance.

From the repository root on POSIX, with Python 3.11 or newer and PyNaCl installed:

```bash
python -m pip install -r projects/asset-intelligence/dns-review/requirements-auth.txt
python -m lab run host-transfer
```

Selected result:

```json
{
  "status": "host_transfer_exercise_passed",
  "event_count": 2,
  "unsigned_transfer_rejected": true,
  "old_owner_consent_verified": true,
  "successor_acceptance_verified": true,
  "idempotent_retry": true
}
```

The complete temporary exercise reproduces signed synthetic sources, records the
first owner acceptance, rejects an unsigned replacement without changing the
database, signs and applies the exact transfer, then reopens and retries it. Keys
and SQLite files are temporary. No collector, ticket, asset or network is contacted.

## Use the Python interface

Add this project directory to your Python import path. Prepare the originals,
requirements, source enrollment and acceptances using the
[responsibility workflow](HOST_RESPONSIBILITY.md). Independently select all byte
pins, scope, namespace, audience and review instant. Create a new absolute private
database with `ConsentedHostAssignments.create(path)` and record the first fully
verified acceptance using `apply`, with revision 0 and the all-zero predecessor.
The [assignment guide](HOST_ASSIGNMENT.md) describes common arguments and private
filesystem requirements. `host_assignment.py` remains version 1. The separate
`host_transfer_cli.py` below uses only the consent-required version-2 profile.

For a transfer, `options` contains the new policy and acceptance pins plus the
separately retained prior revision and assignment digest. `settings` and `inputs`
remain the exact reviewed source context. The old owner reviews the reproduced
candidate and signs using a separately provisioned in-memory PyNaCl SigningKey:

```python
from host_transfer import ConsentedHostAssignments, create_authorization
from host_responsibility import _sha

store = ConsentedHostAssignments(database_path)
previous = store.inspect()["assignments"][0]["record"]  # select the intended group
candidate, roster = store.candidate(inputs, settings, new_policy, new_claims, **options)
consent = create_authorization(old_policy, previous, candidate, settings,
    signing_key=old_owner_key, issued_at=issued_at, expires_at=expires_at)
# Carry the consent and its independently selected byte pin to the writer.
receipt = store.apply(inputs, settings, new_policy, new_claims,
    authorization=(old_policy, consent, _sha(consent)), **options)
```

Do not automatically choose the first group in a real multi-assignment journal.
Select the intended predecessor and independently pin the received consent bytes.
`candidate` verifies the complete source and successor roster; it does not mutate
state. The consent uses a separate signature domain and binds the exact predecessor
digest, old policy/owner/key and the complete reproduced successor record digest.
Changing the successor policy, acceptance, owner, review, audience or revision
requires new consent. The old policy must match the retained predecessor bytes and
its grant must be active at the selected review instant. Expired or revoked grants
cannot authorize a transfer under that selected policy.

`apply` verifies the successor again, checks complete canonical history and consent
under one immediate transaction, then appends only for the exact current predecessor.
Current identical retries are idempotent; stale competing transfers reject. Native
two-process regression coverage establishes one local winner. The committed record
retains the exact consent byte digest. `owner_release_verified` is true for a
verified transfer, not for the initial assignment or an unassigned release.

## Use local files without a custom Python script

Run the complete file-based exercise from the repository root:

```bash
python projects/asset-intelligence/asset-identity-review/host_transfer_cli.py demo
```

It reaches `host_transfer_cli_exercise_passed` with two retained events inside a
temporary journal, verified old-owner consent and an idempotent retry. All source
files, signing keys, candidate, consent and receipts are temporary. Prepared with
Codex assistance and tested with native SQLite and Ed25519, without a network.

For separately prepared authorized files, use this Bash pattern. Paths must be
absolute; database and outputs need an existing owned mode-0700 parent. Substitute
independently selected pins and settings. Computing a pin from an untrusted received
file does not establish its authority. The [responsibility guide](HOST_RESPONSIBILITY.md)
prepares source evidence, policy and acceptance files. Keep these private.

```bash
cli=projects/asset-intelligence/asset-identity-review/host_transfer_cli.py
python "$cli" init "$DATABASE"

# Select one exact group's policy and acceptance, initially at revision 0 with
# a predecessor of 64 zeroes. For a transfer, select the new policy/acceptance
# and the prior receipt's exact revision and assignment digest instead.
review=("$DATABASE" "$SOURCE_ONE" "$SOURCE_TWO"
  --requirements "$REQUIREMENTS" --expected-requirements-sha256 "$REQUIREMENTS_PIN"
  --authority "$SOURCE_AUTHORITY" --expected-authority-sha256 "$AUTHORITY_PIN"
  --bundle "$SOURCE_BUNDLE" --expected-bundle-sha256 "$BUNDLE_PIN"
  --policy "$SELECTED_POLICY" --expected-policy-sha256 "$POLICY_PIN"
  --claims "$SELECTED_ACCEPTANCES" --expected-claims-sha256 "$ACCEPTANCES_PIN"
  --scope authorized --namespace "$NAMESPACE" --at "$REVIEW_AT"
  --audience "$AUDIENCE" --group-id "$GROUP_ID"
  --expected-revision "$PREVIOUS_REVISION" --expected-assignment-sha256 "$PREVIOUS_ASSIGNMENT_PIN")

# Initial acceptance only. Retain the output receipt and its returned digest.
python "$cli" apply "${review[@]}" --output "$INITIAL_RECEIPT"

# Rebuild review above with the successor policy/acceptance and exact prior state.
python "$cli" candidate "${review[@]}" --output "$CANDIDATE"
# Independently retain the returned output_sha256 as CANDIDATE_PIN.
```

The old owner reviews that exact candidate, all source evidence and the selected
time/policy. On the old owner's authorized local checkout and journal snapshot:

```bash
python "$cli" authorize "${review[@]}" \
  --candidate "$CANDIDATE" --expected-candidate-sha256 "$CANDIDATE_PIN" \
  --old-policy "$OLD_POLICY" --expected-old-policy-sha256 "$OLD_POLICY_PIN" \
  --seed-file "$PRIVATE_OLD_OWNER_SEED" --issued-at "$ISSUED_AT" \
  --expires-at "$EXPIRES_AT" --output "$CONSENT"
# Carry the consent and independently retained output_sha256 to the writer.
python "$cli" apply "${review[@]}" \
  --old-policy "$OLD_POLICY" --expected-old-policy-sha256 "$OLD_POLICY_PIN" \
  --consent "$CONSENT" --expected-consent-sha256 "$CONSENT_PIN" \
  --output "$TRANSFER_RECEIPT"
python "$cli" inspect "$DATABASE" --output "$NEW_HEADS"
```

The raw 32-byte seed must be an owned, single-link regular file with mode 0400 or
0600. No key is generated or enrolled by these operational commands. Authorize
reproduces every successor field and selects the current predecessor by its complete
identity and digest before loading the private key. It never selects the first
group. The writer revalidates consent and the predecessor inside the existing
transaction; state changing after signing can still reject at apply time.

Each command publishes a new mode-0600 output and prints only its status and digest.
Known existing outputs reject before apply. Database commit and receipt publication
are separate: a later publication failure can leave a committed event without a
receipt. Preserve state and retry identical apply arguments with a new output path;
the current exact retry reports `inserted: false`. Do not reset the database or
silently advance predecessor settings. Inspection verifies linkage, not historical
signatures, current policy freshness or storage rollback protection.

## Compatibility and trust limits

Version 1 and version 2 have different SQLite application IDs, versions and record
purposes. Each reader rejects the other profile. There is no migration or automatic
downgrade. Existing operator-only and DNS workflows keep their behavior.

This verifies enrolled-key consent, not human identity, real asset ownership,
independent organizational approval or remediation. A chosen historical review
instant is not a trusted current clock. Current owner-policy distribution and
revocation freshness remain external. Inspection checks logical history and consent
digest links, not historical signatures or retained consent-file availability.
Keep original policies, claims, consent bytes and receipts in private storage.

The existing 8 MiB/1000-event journal and 4 KiB record bounds apply. The separate
[complete history checkpoint](HOST_HISTORY_CHECKPOINT.md) now compares every logical
event against an independently retained checkpoint pin and rejects an older valid
copy relative to that pin. It does not enroll a journal or establish which checkpoint
is latest. Standalone release, protected pin distribution, global exclusivity and
writer fencing remain unfinished. Replacing both local state and its trusted pin
bypasses that comparison. No power-loss durability or hostile-filesystem claim is
made. Next: enroll the intended journal and distribute selected checkpoints before
using it as operational ownership state.

```bash
python -m unittest discover -s projects/asset-intelligence/asset-identity-review/tests -v
```
