"""Authorize an exact local issuer handover with old and new enrolled keys."""

import argparse
import base64
import json
from pathlib import Path
import sys

import source_auth as auth
import source_policy_state as state
from asset_review import _canonical, _exact, _publish, _read
from source_claims import _seed
from source_review import _pin

PURPOSE = 'lab-asset-source-issuer-rotation-v1'
DOMAIN = PURPOSE.encode('ascii') + b'\x00'
CERTIFICATE_LIMIT = 8192
FIELDS = ('schema_version', 'purpose', 'scope', 'namespace', 'audience',
          'old_issuer_sha256', 'new_issuer_sha256', 'old_key_id', 'new_key_id',
          'previous_state_sha256', 'previous_update_sha256', 'new_update_sha256',
          'issued_at', 'expires_at', 'signature_b64')


def _inputs(old_issuer, new_issuer, authority, update, options, certificate=None, certificate_pin=None):
    # Check every separately selected byte pin before parsing any policy or state.
    inputs = [(old_issuer, auth.AUTHORITY_LIMIT, options['expected_old_issuer_sha256']),
              (new_issuer, auth.AUTHORITY_LIMIT, options['expected_new_issuer_sha256']),
              (authority, auth.AUTHORITY_LIMIT, options['expected_authority_sha256']),
              (update, state.UPDATE_LIMIT, options['expected_update_sha256'])]
    if certificate is not None:
        inputs.append((certificate, CERTIFICATE_LIMIT, certificate_pin))
    for data, limit, pin in inputs:
        if type(data) is not bytes or not 0 < len(data) <= limit:
            raise ValueError('bounded rotation input required')
        _pin(data, pin)
    state._hash(options['expected_state_sha256'])


def _prepare(path, old_data, new_data, authority, update, options):
    context = {key: options[key] for key in ('scope', 'namespace', 'audience', 'at')}
    previous, _ = state._snapshot(path, options['expected_state_sha256'], old_data,
        dict(context, expected_issuer_sha256=options['expected_old_issuer_sha256']), historical=True)
    old = state._issuer(old_data, options['expected_old_issuer_sha256'],
                        context['scope'], context['namespace'], context['audience'])
    new = state._issuer(new_data, options['expected_new_issuer_sha256'],
                        context['scope'], context['namespace'], context['audience'])
    if (old['key_id'] == new['key_id'] or old['public_key_b64'] == new['public_key_b64']):
        raise ValueError('rotation requires a distinct issuer key and key ID')
    successor = state.verify_update(authority, new_data, update,
        expected_authority_sha256=options['expected_authority_sha256'],
        expected_issuer_sha256=options['expected_new_issuer_sha256'],
        expected_update_sha256=options['expected_update_sha256'], **context)
    if (successor['sequence'] != previous['sequence'] + 1 or
            successor['previous_update_sha256'] != previous['update_sha256']):
        raise ValueError('new issuer must sign the exact selected successor')
    binding = dict(schema_version=1, purpose=PURPOSE, scope=context['scope'], namespace=context['namespace'],
        audience=context['audience'], old_issuer_sha256=options['expected_old_issuer_sha256'],
        new_issuer_sha256=options['expected_new_issuer_sha256'], old_key_id=old['key_id'], new_key_id=new['key_id'],
        previous_state_sha256=options['expected_state_sha256'],
        previous_update_sha256=previous['update_sha256'], new_update_sha256=options['expected_update_sha256'])
    return previous, old, binding


def _message(value):
    return DOMAIN + _canonical({key: item for key, item in value.items() if key != 'signature_b64'})


def _certificate(data, pin, binding, issuer, at):
    value = state._bounded(data, CERTIFICATE_LIMIT, pin)
    _exact(value, FIELDS)
    if (type(value['schema_version']) is not int or value['schema_version'] != 1 or
            any(value[key] != expected for key, expected in binding.items())):
        raise ValueError('rotation certificate context differs')
    auth._window(value, issuer, issuer['maximum_validity_seconds'], at)
    _, VerifyKey, BadSignatureError = auth._crypto()
    try:
        VerifyKey(auth._decode(issuer['public_key_b64'], 32)).verify(
            _message(value), auth._decode(value['signature_b64'], 64))
    except BadSignatureError:
        raise ValueError('old issuer rotation signature did not verify') from None
    return value


def issue_rotation(path, old_issuer, new_issuer, authority, update, *, signing_key,
                   issued_at, expires_at, **options):
    _inputs(old_issuer, new_issuer, authority, update, options)
    with state._lock(path, False):
        _, old, binding = _prepare(path, old_issuer, new_issuer, authority, update, options)
        SigningKey, _, _ = auth._crypto()
        if (not isinstance(signing_key, SigningKey) or
                signing_key.verify_key.encode() != auth._decode(old['public_key_b64'], 32)):
            raise ValueError('signer differs from selected old issuer')
        value = dict(binding, issued_at=issued_at, expires_at=expires_at)
        auth._window(value, old, old['maximum_validity_seconds'], options['at'])
        value['signature_b64'] = base64.b64encode(signing_key.sign(_message(value)).signature).decode('ascii')
        data = _canonical(value) + b'\n'
        _certificate(data, state.digest(data), binding, old, options['at'])
        return data


def rotate_issuer(path, old_issuer, new_issuer, authority, update, certificate, *,
                  expected_certificate_sha256, apply=False, **options):
    """Verify against a selected prior state, optionally replace that state under its lock."""
    if type(apply) is not bool:
        raise ValueError('explicit rotation mode required')
    if type(certificate) is not bytes:
        raise ValueError('bounded rotation certificate required')
    _inputs(old_issuer, new_issuer, authority, update, options, certificate, expected_certificate_sha256)
    with state._lock(path, apply):
        previous, old, binding = _prepare(path, old_issuer, new_issuer, authority, update, options)
        _certificate(certificate, expected_certificate_sha256, binding, old, options['at'])
        selected = dict(schema_version=1, scope=options['scope'], namespace=options['namespace'],
            audience=options['audience'], issuer_sha256=options['expected_new_issuer_sha256'],
            authority_sha256=options['expected_authority_sha256'], update_sha256=options['expected_update_sha256'],
            sequence=previous['sequence'] + 1, authority_json=authority.decode('utf-8'),
            update_json=update.decode('utf-8'), previous_state_sha256=options['expected_state_sha256'],
            accepted_at=options['at'])
        data = _canonical(selected) + b'\n'
        if len(data) > state.STATE_LIMIT:
            raise ValueError('rotated state exceeds bound')
        if apply:
            state._replacement(path, data)
        return dict(status='source_issuer_rotated' if apply else 'source_issuer_rotation_verified',
            proposed_state_sha256=state.digest(data), certificate_sha256=expected_certificate_sha256,
            previous_state_sha256=options['expected_state_sha256'],
            new_issuer_sha256=options['expected_new_issuer_sha256'],
            new_update_sha256=options['expected_update_sha256'], sequence=selected['sequence'],
            state_replaced=apply, global_latest_verified=False, source_truth_verified=False)


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ['demo']:
        try:
            from demo_source_issuer_rotation import exercise
            print(json.dumps(exercise(), sort_keys=True)); return 0
        except (OSError, ValueError, KeyError, TypeError):
            print('source issuer rotation exercise rejected; inspect local prerequisites privately', file=sys.stderr)
            return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('issue', 'verify', 'rotate'):
        command = commands.add_parser(name, allow_abbrev=False)
        for field in ('state', 'expected-state-sha256', 'old-issuer', 'expected-old-issuer-sha256',
                      'new-issuer', 'expected-new-issuer-sha256', 'authority', 'expected-authority-sha256',
                      'update', 'expected-update-sha256', 'scope', 'namespace', 'audience', 'at'):
            command.add_argument('--' + field, required=True)
        if name == 'issue':
            for field in ('seed-file', 'issued-at', 'expires-at', 'output'):
                command.add_argument('--' + field, required=True)
        else:
            command.add_argument('--certificate', required=True)
            command.add_argument('--expected-certificate-sha256', required=True)
    args = parser.parse_args(arguments)
    try:
        originals = (_read(args.old_issuer, auth.AUTHORITY_LIMIT), _read(args.new_issuer, auth.AUTHORITY_LIMIT),
                     _read(args.authority, auth.AUTHORITY_LIMIT), _read(args.update, state.UPDATE_LIMIT))
        options = {key: getattr(args, key) for key in ('expected_state_sha256', 'expected_old_issuer_sha256',
            'expected_new_issuer_sha256', 'expected_authority_sha256', 'expected_update_sha256',
            'scope', 'namespace', 'audience', 'at')}
        if args.command == 'issue':
            _inputs(*originals, options)
            with state._lock(args.state, False):
                _prepare(args.state, *originals, options)
            SigningKey, _, _ = auth._crypto()
            data = issue_rotation(args.state, *originals, signing_key=SigningKey(_seed(args.seed_file)),
                issued_at=args.issued_at, expires_at=args.expires_at, **options)
            _publish(Path(args.output), data)
            result = dict(status='source_issuer_rotation_issued', certificate_sha256=state.digest(data), state_replaced=False)
        else:
            result = rotate_issuer(args.state, *originals, _read(args.certificate, CERTIFICATE_LIMIT),
                expected_certificate_sha256=args.expected_certificate_sha256,
                apply=args.command == 'rotate', **options)
        print(json.dumps(result, sort_keys=True)); return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RecursionError, OverflowError):
        print('source issuer rotation rejected; check local originals, independent pins, context and time', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
