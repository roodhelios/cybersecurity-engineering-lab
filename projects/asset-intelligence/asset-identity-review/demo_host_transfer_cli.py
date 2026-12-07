"""Exercise the file-based consent workflow using temporary synthetic inputs."""

import json
from pathlib import Path
import tempfile

import host_responsibility as owners
from asset_review import _canonical
from demo_host_assignment import successor
from demo_host_responsibility import prepare_fixture
from demo_source_claims import run
from host_assignment import ZERO
from host_transfer_cli import main


def prepare(root):
    inputs, settings, policy, key, group, originals, context = prepare_fixture(root)
    claim = owners.create_claim(inputs, settings, policy, expected_policy_sha256=owners._sha(policy),
        audience='host-triage', group_id=group['group_id'], signing_key=key,
        issued_at='2026-11-17T00:01:00Z', expires_at='2026-11-17T00:31:00Z')
    claims = _canonical(dict(schema_version=1, claims=[claim]))
    next_policy, next_claims = successor(inputs, settings, policy, group)
    for name, raw in (('acceptances.json', claims), ('next-owners.json', next_policy),
                      ('next-acceptances.json', next_claims)):
        (root/name).write_bytes(raw)
    database = root/'consented.sqlite'
    run(main, ['init', str(database)])
    common = [str(database), *originals, *context, '--audience', 'host-triage', '--group-id', group['group_id']]

    def options(policy_name, claims_name, revision, pin):
        return [*common, '--policy', str(root/policy_name), '--expected-policy-sha256',
            owners._sha((root/policy_name).read_bytes()), '--claims', str(root/claims_name),
            '--expected-claims-sha256', owners._sha((root/claims_name).read_bytes()),
            '--expected-revision', str(revision), '--expected-assignment-sha256', pin]

    initial = options('owners.json', 'acceptances.json', 0, ZERO)
    first_path = root/'initial-receipt.json'
    run(main, ['apply', *initial, '--output', str(first_path)])
    first = json.loads(first_path.read_bytes())
    proposed = options('next-owners.json', 'next-acceptances.json', 1, first['assignment_sha256'])
    candidate = root/'candidate.json'
    selected = run(main, ['candidate', *proposed, '--output', str(candidate)])
    sign = ['authorize', *proposed, '--candidate', str(candidate), '--expected-candidate-sha256',
        selected['output_sha256'], '--old-policy', str(root/'owners.json'),
        '--expected-old-policy-sha256', owners._sha(policy), '--seed-file', str(root/'owner.seed'),
        '--issued-at', '2026-11-17T00:01:00Z', '--expires-at', '2026-11-17T00:31:00Z']
    return database, initial, proposed, sign


def exercise():
    with tempfile.TemporaryDirectory(prefix='lab-host-transfer-cli-') as directory:
        root = Path(directory)
        database, initial, proposed, sign = prepare(root)
        consent = root/'consent.json'
        signed = run(main, [*sign, '--output', str(consent)])
        authorization = ['--old-policy', str(root/'owners.json'), '--expected-old-policy-sha256',
            owners._sha((root/'owners.json').read_bytes()), '--consent', str(consent),
            '--expected-consent-sha256', signed['output_sha256']]
        receipt = root/'transfer-receipt.json'
        run(main, ['apply', *proposed, *authorization, '--output', str(receipt)])
        run(main, ['apply', *proposed, *authorization, '--output', str(root/'retry.json')])
        run(main, ['inspect', str(database), '--output', str(root/'heads.json')])
        state = json.loads((root/'heads.json').read_bytes())
        recorded = json.loads(receipt.read_bytes())
        retried = json.loads((root/'retry.json').read_bytes())
        if (state['event_count'] != 2 or recorded['revision'] != 2 or
                not recorded['owner_release_verified'] or retried['inserted']):
            raise ValueError('file-based transfer did not reproduce')
    return dict(status='host_transfer_cli_exercise_passed', event_count=2,
        candidate_reproduced=True, old_owner_consent_verified=True, successor_acceptance_verified=True,
        idempotent_retry=True, temporary_keys_only=True, artifacts_retained=False,
        global_exclusivity_verified=False, storage_rollback_protection=False, asset_ownership_verified=False)


if __name__ == '__main__':
    print(json.dumps(exercise(), sort_keys=True))
