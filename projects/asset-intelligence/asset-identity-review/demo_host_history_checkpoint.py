"""Native temporary consent transfer, complete checkpoint and older-copy rejection."""

import json
from pathlib import Path
import tempfile

import host_responsibility as owners
from demo_host_transfer_cli import prepare
from demo_source_claims import run
from host_transfer_cli import main as transfer
from host_history_checkpoint import main, verify_checkpoint


def exercise():
    with tempfile.TemporaryDirectory(prefix='lab-host-history-') as directory:
        root = Path(directory)
        database, _, proposed, sign = prepare(root)
        older = database.read_bytes()
        consent = root/'consent.json'
        signed = run(transfer, [*sign, '--output', str(consent)])
        authorization = ['--old-policy', str(root/'owners.json'), '--expected-old-policy-sha256',
            owners._sha((root/'owners.json').read_bytes()), '--consent', str(consent),
            '--expected-consent-sha256', signed['output_sha256']]
        run(transfer, ['apply', *proposed, *authorization, '--output', str(root/'transfer.json')])
        checkpoint = root/'checkpoint.json'
        created = run(main, ['create', str(database), '--output', str(checkpoint)])
        raw = checkpoint.read_bytes()
        pin = created['checkpoint_sha256']
        result = run(main, ['verify', str(database), '--checkpoint', str(checkpoint), '--expected-sha256', pin])
        advanced = database.read_bytes()
        database.write_bytes(older)
        try: verify_checkpoint(database, raw, expected_sha256=pin)
        except ValueError: pass
        else: raise ValueError('older valid copy matched the newer checkpoint')
        database.write_bytes(advanced)
        verify_checkpoint(database, raw, expected_sha256=pin)
        if result['event_count'] != 2 or not result['selected_history_matched']:
            raise ValueError('complete checkpoint exercise did not reproduce')
    return dict(status='host_history_checkpoint_exercise_passed', event_count=2, assignment_count=1,
        selected_history_matched=True, older_valid_copy_rejected=True,
        historical_signatures_reverified=False, latest_checkpoint_verified=False,
        global_exclusivity_verified=False, asset_ownership_verified=False,
        temporary_keys_only=True, artifacts_retained=False)


if __name__ == '__main__': print(json.dumps(exercise(), sort_keys=True))
