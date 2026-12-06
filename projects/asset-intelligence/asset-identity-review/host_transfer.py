"""Consent-required host review transfers, separate from operator-only journals."""

import base64
import json

import host_responsibility as owners
from asset_review import _canonical, _digest, _exact
from host_assignment import HostAssignments, IDENTITY, ZERO, _pin

PURPOSE = 'lab-host-review-transfer-consent-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\x00'
LIMIT = 4096


def _message(value):
    return DOMAIN + _canonical({k:v for k,v in value.items() if k != 'signature_b64'})


def _grant(policy_data, previous, candidate, settings):
    if (previous is None or candidate['revision'] != previous['revision']+1 or
            candidate['predecessor_sha256'] != _digest(previous) or
            any(previous[k] != candidate[k] for k in (*IDENTITY, 'group_sha256')) or
            candidate['policy_sha256'] == previous['policy_sha256'] or
            (candidate['owner_id'], candidate['key_id']) == (previous['owner_id'], previous['key_id'])):
        raise ValueError('exact changed successor and predecessor required')
    owners._bounded_pin(policy_data, previous['policy_sha256'], owners.POLICY_LIMIT)
    candidates = dict(source_review_sha256=previous['source_review_sha256'], groups=[dict(
        group_id=previous['group_id'], group_sha256=previous['group_sha256'], state='pending_owner_acceptance')])
    # Validate the complete pinned old policy, including grants for other groups.
    policy = owners._parse(policy_data)
    if (type(policy) is not dict or type(policy.get('grants')) is not list or
            len(policy['grants']) > owners.MAX_GRANTS):
        raise ValueError('bounded predecessor policy grants required')
    for grant in policy['grants']:
        if type(grant) is not dict:
            raise ValueError('predecessor policy grant must be an object')
        if grant.get('group_id') != previous['group_id']:
            candidates['groups'].append(dict(group_id=grant.get('group_id'),
                group_sha256=grant.get('group_sha256'), state='pending_owner_acceptance'))
    policy, grants = owners._policy(policy_data, previous['policy_sha256'], candidates,
                                    settings, previous['audience'])
    grant = grants.get(previous['group_id'])
    if grant is None or any(grant[k] != previous[k] for k in ('owner_id','key_id')):
        raise ValueError('predecessor owner is not enrolled in its exact policy')
    return policy, grant


def _validate(value, policy_data, previous, candidate, settings):
    _exact(value, ('schema_version','purpose','predecessor_sha256','successor_sha256',
        'policy_sha256','owner_id','key_id','issued_at','expires_at','signature_b64'))
    policy, grant = _grant(policy_data, previous, candidate, settings)
    expected = dict(purpose=PURPOSE, predecessor_sha256=_digest(previous),
        successor_sha256=_digest(candidate), policy_sha256=previous['policy_sha256'],
        owner_id=previous['owner_id'], key_id=previous['key_id'])
    if (type(value['schema_version']) is not int or value['schema_version'] != 1 or
            any(value[k] != v for k,v in expected.items())):
        raise ValueError('transfer consent differs from exact predecessor or successor')
    owners.auth._window(value, grant, policy['maximum_validity_seconds'], settings['at'])
    _, VerifyKey, BadSignatureError = owners.auth._crypto()
    try:
        VerifyKey(owners.auth._decode(grant['public_key_b64'],32)).verify(
            _message(value), owners.auth._decode(value['signature_b64'],64))
    except BadSignatureError:
        raise ValueError('transfer consent signature did not verify') from None


def create_authorization(policy_data, previous, candidate, settings, *, signing_key, issued_at, expires_at):
    """Sign a reproduced candidate selected by the old owner; never mutate a journal."""
    _, grant = _grant(policy_data, previous, candidate, settings)
    SigningKey, _, _ = owners.auth._crypto()
    if (not isinstance(signing_key, SigningKey) or
            signing_key.verify_key.encode() != owners.auth._decode(grant['public_key_b64'],32)):
        raise ValueError('signer differs from predecessor owner grant')
    value = dict(schema_version=1, purpose=PURPOSE, predecessor_sha256=_digest(previous),
        successor_sha256=_digest(candidate), policy_sha256=previous['policy_sha256'],
        owner_id=previous['owner_id'], key_id=previous['key_id'], issued_at=issued_at, expires_at=expires_at)
    value['signature_b64'] = base64.b64encode(signing_key.sign(_message(value)).signature).decode('ascii')
    _validate(value, policy_data, previous, candidate, settings)
    return _canonical(value)


class ConsentedHostAssignments(HostAssignments):
    application_id = 0x4C484132
    version = 2
    purpose = 'lab-host-review-assignment-v2'
    extra_fields = ('transfer_authorization_sha256',)
    consent_required = True

    @staticmethod
    def _check_extension(record, previous):
        pin = record['transfer_authorization_sha256']; _pin(pin)
        if (previous is None) != (pin == ZERO):
            raise ValueError('transfer consent history differs')

    @staticmethod
    def _authorization_record(authorization):
        if authorization is None:
            return dict(transfer_authorization_sha256=ZERO)
        if type(authorization) is not tuple or len(authorization) != 3:
            raise ValueError('old policy, consent bytes and independent consent pin required')
        policy, raw, pin = authorization
        owners._bounded_pin(policy, owners._sha(policy), owners.POLICY_LIMIT)
        owners._bounded_pin(raw, pin, LIMIT)
        return dict(transfer_authorization_sha256=owners._sha(raw))

    @staticmethod
    def _authorize(record, previous, authorization, settings):
        if record['revision'] == 1:
            if previous is not None or authorization is not None:
                raise ValueError('initial assignment must not contain transfer consent')
            return
        if authorization is None:
            raise ValueError('old owner transfer consent required')
        policy, raw, _ = authorization
        candidate = {k:v for k,v in record.items() if k != 'transfer_authorization_sha256'}
        _validate(owners._parse(raw), policy, previous, candidate, settings)


def exercise():
    from pathlib import Path
    import tempfile
    from demo_host_responsibility import prepare_fixture
    from demo_host_assignment import successor
    with tempfile.TemporaryDirectory(prefix='lab-host-transfer-') as directory:
        root = Path(directory)
        inputs,settings,policy,key,group,_,_ = prepare_fixture(root)
        claim = owners.create_claim(inputs,settings,policy,expected_policy_sha256=owners._sha(policy),
            audience='host-triage',group_id=group['group_id'],signing_key=key,
            issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
        claims = _canonical(dict(schema_version=1,claims=[claim]))
        store = ConsentedHostAssignments.create(root/'consented.sqlite')
        options = dict(group_id=group['group_id'], expected_revision=0, expected_assignment_sha256=ZERO,
            expected_policy_sha256=owners._sha(policy), expected_claims_sha256=owners._sha(claims),
            audience='host-triage')
        first = store.apply(inputs,settings,policy,claims,**options)
        previous = store.inspect()['assignments'][0]['record']
        next_policy, next_claims = successor(inputs,settings,policy,group)
        options.update(expected_revision=1, expected_assignment_sha256=first['assignment_sha256'],
            expected_policy_sha256=owners._sha(next_policy), expected_claims_sha256=owners._sha(next_claims))
        before = store.path.read_bytes()
        try: store.apply(inputs,settings,next_policy,next_claims,**options)
        except ValueError: pass
        else: raise ValueError('unsigned transfer accepted')
        if store.path.read_bytes() != before: raise ValueError('rejected transfer changed state')
        candidate, _ = store.candidate(inputs,settings,next_policy,next_claims,**options)
        raw = create_authorization(policy,previous,candidate,settings,signing_key=key,
            issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
        result = store.apply(inputs,settings,next_policy,next_claims,authorization=(policy,raw,owners._sha(raw)),**options)
        retry = store.apply(inputs,settings,next_policy,next_claims,authorization=(policy,raw,owners._sha(raw)),**options)
        state = ConsentedHostAssignments(store.path).inspect()
        if state['event_count'] != 2 or not result['owner_release_verified'] or retry['inserted']:
            raise ValueError('consented transfer did not reproduce')
    return dict(status='host_transfer_exercise_passed',event_count=2,retained_revision=2,
        unsigned_transfer_rejected=True,old_owner_consent_verified=True,successor_acceptance_verified=True,
        idempotent_retry=True,global_exclusivity_verified=False,storage_rollback_protection=False,
        human_identity_verified=False,asset_ownership_verified=False,temporary_keys_only=True)


if __name__ == '__main__': print(json.dumps(exercise(),sort_keys=True))
