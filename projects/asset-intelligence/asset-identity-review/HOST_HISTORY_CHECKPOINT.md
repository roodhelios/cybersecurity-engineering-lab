# Check a complete consent-required host journal

A version-2 journal can have valid internal linkage after an older copy is restored.
Inspection alone cannot tell it from the state a recipient selected later. This
workflow retains a small checkpoint of every logical event row, then compares a
candidate journal against that exact independently pinned checkpoint. Prepared with
Codex assistance. It changes no assignment or policy.

## Run the complete local exercise

From the repository root, use Python 3.11 or newer on POSIX. The exercise needs the
existing optional PyNaCl dependency for its source, acceptance and consent fixtures:

```bash
python -m pip install -r projects/asset-intelligence/dns-review/requirements-auth.txt
python -m lab run host-history-checkpoint
```

Selected result:

```json
{
  "status": "host_history_checkpoint_exercise_passed",
  "event_count": 2,
  "assignment_count": 1,
  "selected_history_matched": true,
  "older_valid_copy_rejected": true,
  "historical_signatures_reverified": false,
  "latest_checkpoint_verified": false,
  "asset_ownership_verified": false
}
```

Temporary native Ed25519 fixtures first complete a consent-required transfer using
the existing file CLI. The exercise creates and verifies a checkpoint, replaces the
closed database with its older valid copy, confirms rejection against the later pin,
then restores and verifies the selected state. All files and keys are temporary.
No network, collector, cloud service or remediation is involved.

## Retain and verify your selected state

Start with the [version-2 consent journal](HOST_TRANSFER.md). Keep the database and
checkpoint in private owned directories, with trusted POSIX ancestors and cooperative
writers. Stop writers before treating a saved database copy as a portable backup.
Checkpoint creation itself reads a consistent snapshot in one read-only transaction.

```bash
checkpoint_cli=projects/asset-intelligence/asset-identity-review/host_history_checkpoint.py
python "$checkpoint_cli" create "$DATABASE" --output "$NEW_CHECKPOINT"
# Independently retain the returned checkpoint_sha256 as CHECKPOINT_PIN.
python "$checkpoint_cli" verify "$CANDIDATE_DATABASE" \
  --checkpoint "$NEW_CHECKPOINT" --expected-sha256 "$CHECKPOINT_PIN"
```

Use absolute paths beneath owned mode-0700 parents. Creation exclusively publishes
a new mode-0600 checkpoint file and preserves existing outputs. Received checkpoint
files must also be owned mode-0600 single-link regular files, at most 4 KiB. Stdout
contains status, checkpoint digest and counts, never raw journal records or paths.
Failures return exit 2 with a fixed diagnostic and never modify the candidate journal.

Verification checks the checkpoint's independent SHA-256 pin before opening SQLite.
It does not parse supplied checkpoint JSON. Instead it validates the complete native
version-2 schema and event chain, computes the expected canonical checkpoint, and
compares every byte. Repinned missing/extra fields and noncanonical JSON still reject.
Version-1 operator-only journals reject, even if their assignment counts agree.

The domain-separated history digest covers sequence, stored assignment digest and
canonical record text for every event, including earlier consent-digest links. Final
heads and counts alone cannot substitute for that ordered history. Logical comparison
does not depend on SQLite page layout, so a valid copied or vacuumed file can match.
The existing 8 MiB database, 1,000-event and 4 KiB-record bounds still apply.

## What matching means

`selected_history_matched: true` means the candidate's validated logical rows match
the checkpoint whose bytes you independently selected. An advanced journal also
differs from an older checkpoint. Retain a new checkpoint and deliberately advance
the independent pin when accepting later history. The tool does not find or decide
which checkpoint is latest.

The checkpoint is unsigned. It does not enroll a database identity, authenticate its
sender, reverify historical source/owner/consent signatures, check current revocation,
or grant operational asset ownership. Two distinct databases with identical logical
history match, including two empty journals. The synthetic test for changed event
order demonstrates structural history comparison, not valid historical signatures.

If an attacker replaces both the journal and the checkpoint pin you trust, this
comparison cannot detect the replacement. Independent pin distribution, journal
enrollment, writer fencing and global exclusivity remain unfinished. Matching is a
point-in-time read, not a guard attached to a later apply transaction. Publication
does not guarantee power-loss durability, atomic multi-file handoff or isolation from
hostile same-user filesystem changes. Original evidence and consent files must be
retained separately to support later signature review.

Next: independently enroll the intended journal and distribute selected checkpoint
updates before using these comparisons as operational trust state.

```bash
python -m unittest discover -s projects/asset-intelligence/asset-identity-review/tests -v
python -m unittest discover -s tests -v
```
