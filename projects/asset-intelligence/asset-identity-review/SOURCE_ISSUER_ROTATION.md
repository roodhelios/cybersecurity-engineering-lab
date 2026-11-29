# Hand over one selected source-policy issuer

Ordinary policy advancement keeps the issuer pin fixed. This separate workflow
permits one exact local handover when the selected old issuer can still authorize
it and the new issuer signs the exact successor update. It does not recover a lost
or compromised trust root or establish globally latest policy.

## Run the complete offline exercise

From the repository root, in a virtual environment with the optional signing package:

```bash
python -m pip install -r projects/asset-intelligence/dns-review/requirements-auth.txt
python projects/asset-intelligence/asset-identity-review/source_issuer_rotation.py demo
python -m unittest discover -s projects/asset-intelligence/asset-identity-review/tests
```

Expected JSON includes `status: source_issuer_rotation_exercise_passed`,
`selected_sequence: 3`, `group_count: 6`, `unresolved_component_count: 1`,
`old_handover_replay_rejected: true`, and false global-latest/source-truth flags.
The demo uses fresh temporary issuer/source keys and real Ed25519 signatures. It
issues a handover, verifies without replacing state, applies it, advances normally
under the new key and completes source review. Old handover replay rejects. All
files/keys are discarded. Fixed November 17, 2026 instants are fixture claims.

## Select and authorize the transition

Use the existing [issuer schema and state protocol](SOURCE_POLICY_STATE.md).
Select the old state and issuer through independently retained hashes. Separately
review the new issuer JSON, authority and successor update bytes and their pins.
New and old issuer scope/namespace/audience must match. Public keys and key IDs
must differ. Operational enrollment and protected seed provisioning remain external.

1. Have the new issuer create a normal `source_policy_state.py issue` update at
   exactly old sequence plus one with the selected old update hash as predecessor.
2. Use `source_issuer_rotation.py issue` with the old issuer's protected seed to
   authorize that exact update and new issuer. It validates the old state and the
   new issuer signature before seed access in the CLI. Save the resulting private
   certificate and its returned hash.
3. Retain a separate private mode-0600 copy of the old state before applying anything.
   `verify` checks the handover against that selected predecessor without replacing
   it. `rotate` checks the same inputs while holding the existing exclusive state
   lock, then atomically replaces that state's head.
4. Retain the returned `proposed_state_sha256` from **rotate** as the new state pin
   and `new_issuer_sha256` as its issuer pin. Continue normal source-policy advancement
   and selected source review with those pins. An old issuer cannot continue against
   the selected new head. Other stores and explicitly selected historical workflows
   are not automatically revoked.

Every command takes `--state`, `--expected-state-sha256`, `--old-issuer`,
`--expected-old-issuer-sha256`, `--new-issuer`, `--expected-new-issuer-sha256`,
`--authority`, `--expected-authority-sha256`, `--update`, `--expected-update-sha256`,
`--scope`, `--namespace`, `--audience` and an independently supplied `--at`.
Issue additionally requires `--seed-file`, `--issued-at`, `--expires-at` and a new
`--output`. Verify/rotate require `--certificate` and
`--expected-certificate-sha256`. Each subcommand supports `--help`. Private seeds
keep the existing owned/singly-linked/32-byte/mode0400-or0600 checks.

## Retain and inspect a fixture handover

This recipe creates fresh synthetic keys outside Git and runs the actual CLI
parsers. It leaves private fixture files for inspection, not operational trust:

```bash
PYTHONPATH=projects/asset-intelligence/asset-identity-review python - <<'PY'
from pathlib import Path
import tempfile
from demo_source_issuer_rotation import prepare
from demo_source_claims import run
import source_issuer_rotation as rotation
root = Path(tempfile.mkdtemp(prefix='lab-issuer-review-'))
_, _, _, options = prepare(root)
args = ['--state', str(root/'state.json'), '--old-issuer', str(root/'issuer.json'),
        '--new-issuer', str(root/'new-issuer.json'), '--authority', str(root/'authority.json'),
        '--update', str(root/'successor.json')]
for key, value in options.items():
    args += ['--'+key.replace('_', '-'), value]
created = run(rotation.main, ['issue', *args, '--seed-file', str(root/'issuer-seed'),
    '--issued-at', '2026-11-17T00:01:00Z', '--expires-at', '2026-11-17T00:31:00Z',
    '--output', str(root/'handover.json')])
proof = ['--certificate', str(root/'handover.json'),
         '--expected-certificate-sha256', created['certificate_sha256']]
assert not run(rotation.main, ['verify', *args, *proof])['state_replaced']
assert run(rotation.main, ['rotate', *args, *proof])['state_replaced']
print(root)
PY
```

Remove these fixture keys/files after inspection. No production credential is
rotated, deleted, tested externally or revoked by this workflow.

## What is verified and retained

The old signature has its own `lab-asset-source-issuer-rotation-v1` purpose and
null-delimited domain. Its exact schema binds both issuer hashes/IDs, prior state
and update hashes, exact new update hash, context and validity window. The new
update supplies independent proof of the new key's control. All selected input
pins precede parsing; the old state pin precedes its parsing. Strict schema/types,
canonical base64, active issuer windows and signature checks all apply.

An expired selected update can be linked historically at its signed issuance
instant, as in ordinary refresh. That does not make it current authorization. The
old certificate and new signed update must both be valid at the external instant.
An expired old issuer cannot authorize a handover. Lost/revoked roots need a separate
recovery/enrollment process, not a silent pin replacement.

State keeps its existing version-1 shape and prior-state hash. It does not embed
the old-root chain or certificate. Retain the certificate, both issuer files,
authority/update and old state separately to reverify the transition. Verification
uses an explicitly selected instant and does not prove what state is selected now.
Its proposed state hash includes that instant's local acceptance claim and can
differ when a later rotate uses a different instant. Use rotate's returned hash.

Concurrent cooperating processes with the same old pin have one winner. Existing
POSIX no-follow/private-file checks, stable lock and fsynced private atomic replace
apply. Pre-replacement failure preserves the old state. Certificate size is bounded
to 8 KiB; other existing input/state limits remain. Trusted private ancestors and
cooperative writers are required. Directory durability after power loss, cloned
stores, complete historical chain replay, fresh independent checkpoint delivery,
global revocation, real collector identity and source truth remain unverified.
Resetting or repinning stale state defeats relative rollback detection.

Prepared with assistant support. Next: independently authenticated checkpoint
delivery and an explicit compromised-root recovery design before operational use.
