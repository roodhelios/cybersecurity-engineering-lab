"""Review enrolled-key responsibility for exact reproduced host groups."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys

import source_auth as auth
from asset_review import _canonical, _digest, _exact, _label, _publish, _read
from source_claims import _seed
from source_review import MAX_REPORT_BYTES, _instant, _parse, _pin

PURPOSE = 'lab-host-review-responsibility-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\x00'
POLICY_LIMIT = 1024 * 1024
CLAIMS_LIMIT = 1024 * 1024
MAX_GRANTS = 1000


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _bounded_pin(raw, pin, limit):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise ValueError('bounded independently selected bytes required')
    _pin(raw, pin)


def _eligible(group):
    return (group['identity_status'] == 'matched_identifier_claims' and
            group['conflict_id'] is None and
            len({r['source_id'] for r in group['source_records']}) >= 2)


def inspect(inputs, settings):
    """Regenerate every source signature and constrained observation before grouping."""
    authenticated = auth.review_authenticated(*inputs, **settings)
    native = authenticated['constrained_review']['review']
    rows = []
    for group in native['groups']:
        state = ('pending_owner_acceptance' if _eligible(group) else
                 'blocked_identity_conflict' if group['conflict_id'] is not None else
                 'blocked_no_strong_identifier' if group['identity_status'] == 'no_strong_identifier'
                 else 'pending_source_corroboration')
        rows.append(dict(group_id=group['group_id'], group_sha256=_digest(group),
            identity_status=group['identity_status'], state=state,
            source_records=group['source_records'], conflict_id=group['conflict_id']))
    return dict(schema_version=1, report_type='host-responsibility-candidates',
        scope=settings['scope'], namespace=settings['namespace'], at=settings['at'],
        source_review_sha256=_digest(authenticated), groups=rows,
        collector_key_claims_verified=True, asset_ownership_verified=False,
        source_truth_verified=False, remediation_performed=False)


def _policy(data, pin, candidates, settings, audience):
    _bounded_pin(data, pin, POLICY_LIMIT)
    value = _parse(data)
    _exact(value, ('schema_version', 'scope', 'namespace', 'audience',
                   'source_review_sha256', 'maximum_validity_seconds', 'grants'))
    _label(audience)
    if (type(value['schema_version']) is not int or value['schema_version'] != 1 or
            any(value[k] != v for k, v in dict(scope=settings['scope'], namespace=settings['namespace'],
                audience=audience, source_review_sha256=candidates['source_review_sha256']).items()) or
            type(value['maximum_validity_seconds']) is not int or
            not 1 <= value['maximum_validity_seconds'] <= 86400 or
            type(value['grants']) is not list or len(value['grants']) > MAX_GRANTS):
        raise ValueError('responsibility policy differs from selected review')
    groups = {g['group_id']:g for g in candidates['groups']}
    grants = {}
    key_bindings = {}
    for grant in value['grants']:
        _exact(grant, ('group_id', 'group_sha256', 'owner_id', 'key_id', 'public_key_b64',
                       'status', 'not_before', 'not_after'))
        _label(grant['owner_id']); _label(grant['key_id'])
        public = auth._decode(grant['public_key_b64'], 32)
        group_id = grant['group_id']
        if (type(group_id) is not str or group_id not in groups or group_id in grants or
                grant['group_sha256'] != groups[group_id]['group_sha256'] or
                groups[group_id]['state'] != 'pending_owner_acceptance' or
                grant['status'] not in ('active', 'revoked') or
                _instant(grant['not_before']) >= _instant(grant['not_after'])):
            raise ValueError('grant is ambiguous, ineligible or differs from exact group')
        binding = (grant['owner_id'], grant['key_id'], public)
        # One key ID or public key cannot silently represent different owners.
        for identifier in (('id', grant['key_id']), ('public', public)):
            if identifier in key_bindings and key_bindings[identifier] != binding:
                raise ValueError('ambiguous owner-key enrollment')
            key_bindings[identifier] = binding
        grants[group_id] = grant
    return value, grants


def _message(claim):
    return DOMAIN + _canonical({k:v for k,v in claim.items() if k != 'signature_b64'})


def _validate(claim, grant, candidates, policy_pin, settings, audience, maximum):
    _exact(claim, ('schema_version', 'purpose', 'scope', 'namespace', 'audience',
        'source_review_sha256', 'policy_sha256', 'group_id', 'group_sha256', 'owner_id',
        'key_id', 'issued_at', 'expires_at', 'signature_b64'))
    expected = dict(purpose=PURPOSE, scope=settings['scope'], namespace=settings['namespace'],
        audience=audience, source_review_sha256=candidates['source_review_sha256'],
        policy_sha256=policy_pin, **{k:grant[k] for k in
                                  ('group_id', 'group_sha256', 'owner_id', 'key_id')})
    if (type(claim['schema_version']) is not int or claim['schema_version'] != 1 or
            any(claim[k] != v for k,v in expected.items())):
        raise ValueError('owner claim differs from selected exact review grant')
    auth._window(claim, grant, maximum, settings['at'])
    _, VerifyKey, BadSignatureError = auth._crypto()
    try:
        VerifyKey(auth._decode(grant['public_key_b64'], 32)).verify(
            _message(claim), auth._decode(claim['signature_b64'], 64))
    except BadSignatureError:
        raise ValueError('owner signature did not verify') from None


def create_claim(inputs, settings, policy_data, *, expected_policy_sha256, audience,
                 group_id, signing_key, issued_at, expires_at):
    _bounded_pin(policy_data, expected_policy_sha256, POLICY_LIMIT)
    candidates = inspect(inputs, settings)
    policy, grants = _policy(policy_data, expected_policy_sha256, candidates, settings, audience)
    if group_id not in grants:
        raise ValueError('selected group has no enrolled owner grant')
    grant = grants[group_id]
    SigningKey, _, _ = auth._crypto()
    if (not isinstance(signing_key, SigningKey) or
            signing_key.verify_key.encode() != auth._decode(grant['public_key_b64'], 32)):
        raise ValueError('signer differs from selected owner grant')
    claim = dict(schema_version=1, purpose=PURPOSE, scope=settings['scope'],
        namespace=settings['namespace'], audience=audience,
        source_review_sha256=candidates['source_review_sha256'], policy_sha256=expected_policy_sha256,
        **{k:grant[k] for k in ('group_id', 'group_sha256', 'owner_id', 'key_id')},
        issued_at=issued_at, expires_at=expires_at)
    claim['signature_b64'] = base64.b64encode(signing_key.sign(_message(claim)).signature).decode('ascii')
    _validate(claim, grant, candidates, expected_policy_sha256, settings, audience,
              policy['maximum_validity_seconds'])
    return claim


def review(inputs, settings, policy_data, claims_data, *, expected_policy_sha256,
           expected_claims_sha256, audience):
    # Reject changed context/bundle bytes before any original review or claim parsing.
    _bounded_pin(policy_data, expected_policy_sha256, POLICY_LIMIT)
    _bounded_pin(claims_data, expected_claims_sha256, CLAIMS_LIMIT)
    candidates = inspect(inputs, settings)
    policy, grants = _policy(policy_data, expected_policy_sha256, candidates, settings, audience)
    bundle = _parse(claims_data); _exact(bundle, ('schema_version', 'claims'))
    if (type(bundle['schema_version']) is not int or bundle['schema_version'] != 1 or
            type(bundle['claims']) is not list or len(bundle['claims']) > MAX_GRANTS):
        raise ValueError('bounded exact acceptance bundle required')
    accepted = {}
    for claim in bundle['claims']:
        if type(claim) is not dict or type(claim.get('group_id')) is not str:
            raise ValueError('invalid owner claim')
        group_id = claim['group_id']
        if group_id not in grants or group_id in accepted:
            raise ValueError('unexpected or repeated owner acceptance')
        grant = grants[group_id]
        _validate(claim, grant, candidates, expected_policy_sha256, settings, audience,
                  policy['maximum_validity_seconds'])
        accepted[group_id] = claim
    rows = []
    for row in candidates['groups']:
        claim = accepted.get(row['group_id'])
        state = row['state']
        if state == 'pending_owner_acceptance':
            grant = grants.get(row['group_id'])
            if grant is None:
                state = 'pending_owner_enrollment'
            elif (grant['status'] != 'active' or not
                  _instant(grant['not_before']) <= _instant(settings['at']) < _instant(grant['not_after'])):
                state = 'blocked_owner_grant_inactive'
        rows.append(dict(row, state='accepted_review_responsibility' if claim else state,
            owner_id=claim['owner_id'] if claim else None,
            acceptance_sha256=_digest(claim) if claim else None))
    result = dict(candidates, report_type='host-review-responsibility-roster', audience=audience,
        policy_sha256=expected_policy_sha256, claims_sha256=expected_claims_sha256, groups=rows,
        accepted_group_count=len(accepted), pending_or_blocked_group_count=len(rows)-len(accepted),
        owner_key_claims_verified=True, human_identity_verified=False, exclusive_assignment_verified=False)
    if len(_canonical(result)) > MAX_REPORT_BYTES:
        raise ValueError('responsibility roster exceeds report bound')
    return result


def verify(report_data, inputs, settings, policy_data, claims_data, *, expected_report_sha256, **options):
    _bounded_pin(report_data, expected_report_sha256, MAX_REPORT_BYTES)
    result = review(inputs, settings, policy_data, claims_data, **options)
    if _canonical(_parse(report_data)) != _canonical(result):
        raise ValueError('complete responsibility roster did not reproduce')
    return dict(status='host_responsibility_roster_reproduced',
        accepted_group_count=result['accepted_group_count'], asset_ownership_verified=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('inspect', 'claim', 'review', 'verify'):
        selected = commands.add_parser(name, allow_abbrev=False)
        selected.add_argument('sources', nargs='+', type=Path)
        for field in ('requirements', 'authority', 'bundle'):
            selected.add_argument('--'+field, type=Path, required=True)
            selected.add_argument('--expected-'+field+'-sha256', required=True)
        for field in ('scope', 'namespace', 'at'):
            selected.add_argument('--'+field, required=True)
        selected.add_argument('--output', type=Path, required=True)
        if name != 'inspect':
            selected.add_argument('--policy', type=Path, required=True)
            selected.add_argument('--expected-policy-sha256', required=True)
            selected.add_argument('--audience', required=True)
        if name == 'claim':
            for field in ('group-id', 'issued-at', 'expires-at'):
                selected.add_argument('--'+field, required=True)
            selected.add_argument('--seed-file', type=Path, required=True)
        if name in ('review', 'verify'):
            selected.add_argument('--claims', type=Path, required=True)
            selected.add_argument('--expected-claims-sha256', required=True)
        if name == 'verify':
            selected.add_argument('--expected-report-sha256', required=True)
    args = vars(parser.parse_args(argv)); command = args.pop('command')
    try:
        if not 2 <= len(args['sources']) <= 8:
            raise ValueError('complete source set required')
        inputs = ([_read(p) for p in args.pop('sources')], *(_read(args.pop(k), limit)
            for k,limit in (('requirements',auth.MAX_REQUIREMENTS_BYTES),
                            ('authority',auth.AUTHORITY_LIMIT),('bundle',auth.BUNDLE_LIMIT))))
        settings = {k:args.pop(k) for k in ('expected_requirements_sha256',
            'expected_authority_sha256','expected_bundle_sha256','scope','namespace','at')}
        output = args.pop('output')
        if command == 'inspect':
            document = inspect(inputs, settings)
        else:
            policy = _read(args.pop('policy'), POLICY_LIMIT)
            _bounded_pin(policy, args['expected_policy_sha256'], POLICY_LIMIT)
            if command == 'claim':
                # Public context is checked before loading the separately selected private seed.
                candidates = inspect(inputs, settings)
                selected, grants = _policy(policy, args['expected_policy_sha256'], candidates,
                                           settings, args['audience'])
                if args['group_id'] not in grants:
                    raise ValueError('selected group has no owner grant')
                auth._window(args, grants[args['group_id']], selected['maximum_validity_seconds'],
                             settings['at'])
                SigningKey, _, _ = auth._crypto()
                document = create_claim(inputs, settings, policy,
                    signing_key=SigningKey(_seed(args.pop('seed_file'))), **args)
            else:
                claims = _read(args.pop('claims'), CLAIMS_LIMIT)
                if command == 'verify':
                    result = verify(_read(output,MAX_REPORT_BYTES),inputs,settings,policy,claims,**args)
                else:
                    document = review(inputs, settings, policy, claims, **args)
        if command != 'verify':
            raw = _canonical(document) + b'\n'
            if len(raw) > MAX_REPORT_BYTES:
                raise ValueError('private output exceeds bound')
            _publish(output,raw)
            result = dict(status='host_responsibility_'+command+'_created', output_sha256=_sha(raw),
                          asset_ownership_verified=False)
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: host responsibility failed; check private originals, independent pins, enrollment, '
              'time and new output',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
