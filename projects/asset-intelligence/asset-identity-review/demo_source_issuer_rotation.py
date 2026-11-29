"""Exercise an old-key handover, new-key successor and selected source review locally."""

import base64
import json
from pathlib import Path
import tempfile

import demo_source_claims as claims_demo
import demo_source_policy_state as policy_demo
import source_auth as auth
import source_claims
import source_issuer_rotation as rotation
import source_policy_state as state
from asset_review import _canonical, _publish


def prepare(root):
    old_key, claim_args, context = policy_demo.prepare(root)
    authority, old_issuer = (root / 'authority.json').read_bytes(), (root / 'issuer.json').read_bytes()
    first = state.issue_update(authority, old_issuer, **context,
        expected_authority_sha256=state.digest(authority), signing_key=old_key, sequence=1,
        previous_update_sha256=None, issued_at='2026-11-17T00:01:00Z', expires_at='2026-11-17T00:31:00Z')
    selected = state.select_policy(root / 'state.json', authority, old_issuer, first, **context,
        expected_authority_sha256=state.digest(authority), expected_update_sha256=state.digest(first))
    _publish(root / 'prior-state.json', (root / 'state.json').read_bytes())
    SigningKey, _, _ = auth._crypto(); new_key = SigningKey.generate()
    new_issuer = json.loads(old_issuer)
    new_issuer.update(key_id='successor-issuer', public_key_b64=base64.b64encode(new_key.verify_key.encode()).decode('ascii'))
    new_data = _canonical(new_issuer); (root / 'new-issuer.json').write_bytes(new_data)
    new_context = dict(context, expected_issuer_sha256=state.digest(new_data))
    successor = state.issue_update(authority, new_data, **new_context,
        expected_authority_sha256=state.digest(authority), signing_key=new_key, sequence=2,
        previous_update_sha256=selected['update_sha256'],
        issued_at='2026-11-17T00:01:00Z', expires_at='2026-11-17T00:31:00Z')
    (root / 'successor.json').write_bytes(successor)
    options = {key: context[key] for key in ('scope', 'namespace', 'audience', 'at')}
    options.update(expected_state_sha256=selected['state_sha256'],
        expected_old_issuer_sha256=state.digest(old_issuer), expected_new_issuer_sha256=state.digest(new_data),
        expected_authority_sha256=state.digest(authority), expected_update_sha256=state.digest(successor))
    return old_key, new_key, claim_args, options


def exercise():
    with tempfile.TemporaryDirectory(prefix='lab-issuer-rotation-') as directory:
        root = Path(directory); old_key, new_key, claim_args, options = prepare(root)
        common = ['--state', str(root / 'state.json'), '--old-issuer', str(root / 'issuer.json'),
            '--new-issuer', str(root / 'new-issuer.json'), '--authority', str(root / 'authority.json'),
            '--update', str(root / 'successor.json')]
        for key, value in options.items(): common += ['--' + key.replace('_', '-'), value]
        certificate_path = root / 'handover.json'
        issued = claims_demo.run(rotation.main, ['issue', *common, '--seed-file', str(root / 'issuer-seed'),
            '--issued-at', '2026-11-17T00:01:00Z', '--expires-at', '2026-11-17T00:31:00Z',
            '--output', str(certificate_path)])
        certificate_args = ['--certificate', str(certificate_path), '--expected-certificate-sha256', issued['certificate_sha256']]
        verified = claims_demo.run(rotation.main, ['verify', *common, *certificate_args])
        applied = claims_demo.run(rotation.main, ['rotate', *common, *certificate_args])
        if not applied['state_replaced'] or applied['proposed_state_sha256'] != verified['proposed_state_sha256']:
            raise ValueError('rotation did not select verified state')
        authority, new_issuer = (root / 'authority.json').read_bytes(), (root / 'new-issuer.json').read_bytes()
        context = {key: options[key] for key in ('scope', 'namespace', 'audience', 'at')}
        new_context = dict(context, expected_issuer_sha256=options['expected_new_issuer_sha256'])
        # Normal revision advancement continues under the selected new issuer.
        third = state.issue_update(authority, new_issuer, **new_context,
            expected_authority_sha256=state.digest(authority), signing_key=new_key, sequence=3,
            previous_update_sha256=options['expected_update_sha256'],
            issued_at='2026-11-17T00:01:00Z', expires_at='2026-11-17T00:31:00Z')
        selected = state.select_policy(root / 'state.json', authority, new_issuer, third, **new_context,
            expected_state_sha256=applied['proposed_state_sha256'],
            expected_authority_sha256=state.digest(authority), expected_update_sha256=state.digest(third))
        requirements = json.loads((root / 'source-requirements.json').read_bytes())
        originals = [root / name for name in ('cloud.json', 'endpoint.json')]; claims = []
        for i, rule in enumerate(requirements['sources']):
            path = root / ('claim-' + str(i)); claims.append(path)
            claims_demo.run(source_claims.main, ['claim', str(originals[i]), *claim_args,
                '--source-id', rule['source_id'], '--seed-file', str(root / ('seed-' + str(i))),
                '--issued-at', '2026-11-17T00:01:00Z', '--expires-at', '2026-11-17T00:31:00Z', '--output', str(path)])
        bundle = root / 'bundle.json'
        bundled = claims_demo.run(source_claims.main, ['bundle', *map(str, originals), *claim_args,
            '--claims', *map(str, claims), '--output', str(bundle)])
        report = state.review_selected(root / 'state.json', new_issuer,
            [path.read_bytes() for path in originals], (root / 'source-requirements.json').read_bytes(), bundle.read_bytes(),
            expected_state_sha256=selected['state_sha256'], expected_requirements_sha256=state.digest((root / 'source-requirements.json').read_bytes()),
            expected_bundle_sha256=bundled['bundle_sha256'], **new_context)
        try:
            rotation.rotate_issuer(root / 'state.json', (root / 'issuer.json').read_bytes(), new_issuer,
                authority, (root / 'successor.json').read_bytes(), certificate_path.read_bytes(),
                expected_certificate_sha256=issued['certificate_sha256'], apply=True, **options)
        except ValueError:
            pass
        else:
            raise ValueError('old handover replay accepted')
        counts = report['authenticated_review']['constrained_review']['review']
        return dict(status='source_issuer_rotation_exercise_passed', selected_sequence=selected['sequence'],
            group_count=counts['group_count'], unresolved_component_count=counts['unresolved_component_count'],
            old_handover_replay_rejected=True, global_latest_verified=False, source_truth_verified=False,
            temporary_keys_only=True)


if __name__ == '__main__':
    print(json.dumps(exercise(), sort_keys=True))
