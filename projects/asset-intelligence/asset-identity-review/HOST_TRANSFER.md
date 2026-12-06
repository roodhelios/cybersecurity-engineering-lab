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
filesystem requirements. The legacy command-line journal remains version 1.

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

The existing 8 MiB/1000-event journal and 4 KiB record bounds apply. Standalone
release, independently protected enrollment/checkpoints, global exclusivity and
writer fencing remain unfinished. A same-user rewrite, restored backup or copied
journal can bypass local-history assumptions. No power-loss durability or hostile
filesystem claim is made. Next: enroll the journal and independently retain exact
checkpoints before using it as operational ownership state.

```bash
python -m unittest discover -s projects/asset-intelligence/asset-identity-review/tests -v
```
