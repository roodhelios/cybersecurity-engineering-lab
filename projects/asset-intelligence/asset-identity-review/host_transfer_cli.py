"""Run the consent-required host journal from independently selected local files."""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

import host_responsibility as owners
from asset_review import _canonical, _publish, _read
from host_assignment import IDENTITY, ZERO, _parent
from host_transfer import ConsentedHostAssignments, LIMIT, _grant, create_authorization
from source_claims import _seed


def _review_options(parser):
    parser.add_argument('sources', nargs='+', type=Path)
    for name in ('requirements', 'authority', 'bundle', 'policy', 'claims'):
        parser.add_argument('--'+name, type=Path, required=True)
        parser.add_argument('--expected-'+name+'-sha256', required=True)
    for name in ('namespace', 'at', 'audience', 'group-id', 'expected-assignment-sha256'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--scope', choices=('synthetic', 'owned', 'authorized'), required=True)
    parser.add_argument('--expected-revision', type=int, required=True)


def _load(args):
    if not 2 <= len(args['sources']) <= 8:
        raise ValueError('complete ordered source set required')
    inputs = ([_read(p) for p in args.pop('sources')], *(_read(args.pop(k), limit)
        for k, limit in (('requirements', owners.auth.MAX_REQUIREMENTS_BYTES),
                        ('authority', owners.auth.AUTHORITY_LIMIT), ('bundle', owners.auth.BUNDLE_LIMIT))))
    settings = {k: args.pop(k) for k in ('expected_requirements_sha256',
        'expected_authority_sha256', 'expected_bundle_sha256', 'scope', 'namespace', 'at')}
    policy = _read(args.pop('policy'), owners.POLICY_LIMIT)
    claims = _read(args.pop('claims'), owners.CLAIMS_LIMIT)
    return inputs, settings, policy, claims


def _current_predecessor(store, candidate):
    # Select by complete identity, never by the first group in a multi-group journal.
    previous = next((row['record'] for row in store.inspect()['assignments']
        if all(row['record'][k] == candidate[k] for k in IDENTITY)), None)
    if candidate['revision'] == 1 and previous is None and candidate['predecessor_sha256'] == ZERO:
        return None
    if (previous is None or previous['revision']+1 != candidate['revision'] or
            owners._digest(previous) != candidate['predecessor_sha256']):
        raise ValueError('exact current predecessor required for signing')
    return previous


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for command in ('init', 'inspect', 'candidate', 'authorize', 'apply'):
        sub = commands.add_parser(command, allow_abbrev=False)
        sub.add_argument('database', type=Path)
        if command == 'init':
            continue
        sub.add_argument('--output', type=Path, required=True)
        if command == 'inspect':
            continue
        _review_options(sub)
        if command == 'authorize':
            for name in ('candidate', 'old-policy'):
                sub.add_argument('--'+name, type=Path, required=True)
                sub.add_argument('--expected-'+name+'-sha256', required=True)
            sub.add_argument('--seed-file', type=Path, required=True)
            sub.add_argument('--issued-at', required=True)
            sub.add_argument('--expires-at', required=True)
        if command == 'apply':
            for name in ('old-policy', 'consent'):
                sub.add_argument('--'+name, type=Path)
                sub.add_argument('--expected-'+name+'-sha256')
    args = vars(parser.parse_args(argv))
    command = args.pop('command')
    try:
        if command == 'demo':
            from demo_host_transfer_cli import exercise
            result = exercise()
        elif command == 'init':
            ConsentedHostAssignments.create(args['database'])
            result = dict(status='consented_host_journal_initialized')
        else:
            database = args.pop('database')
            output = args.pop('output')
            _parent(output)
            if os.path.lexists(output):
                raise ValueError('new private output required')
            store = ConsentedHostAssignments(database)
            if command == 'inspect':
                document = store.inspect()
            else:
                special = {k: args.pop(k) for k in tuple(args) if k in (
                    'candidate', 'expected_candidate_sha256', 'old_policy', 'expected_old_policy_sha256',
                    'consent', 'expected_consent_sha256', 'seed_file', 'issued_at', 'expires_at')}
                inputs, settings, policy, claims = _load(args)
                if command in ('candidate', 'authorize'):
                    document, _ = store.candidate(inputs, settings, policy, claims, **args)
                    previous = _current_predecessor(store, document)
                if command == 'authorize':
                    selected = _read(special['candidate'], LIMIT)
                    owners._bounded_pin(selected, special['expected_candidate_sha256'], LIMIT)
                    if selected != _canonical(document)+b'\n':
                        raise ValueError('reviewed candidate differs from complete reproduction')
                    if previous is None:
                        raise ValueError('transfer signing requires an existing assignment')
                    old_policy = _read(special['old_policy'], owners.POLICY_LIMIT)
                    owners._bounded_pin(old_policy, special['expected_old_policy_sha256'], owners.POLICY_LIMIT)
                    _grant(old_policy, previous, document, settings)
                    # All context, candidate and predecessor checks precede private-key loading.
                    SigningKey, _, _ = owners.auth._crypto()
                    raw = create_authorization(old_policy, previous, document, settings,
                        signing_key=SigningKey(_seed(special['seed_file'])),
                        issued_at=special['issued_at'], expires_at=special['expires_at'])+b'\n'
                elif command == 'apply':
                    fields = ('old_policy', 'expected_old_policy_sha256', 'consent', 'expected_consent_sha256')
                    present = [special[k] is not None for k in fields]
                    if any(present) and not all(present):
                        raise ValueError('complete old policy and consent with independent pins required')
                    authorization = None
                    if all(present):
                        old_policy = _read(special['old_policy'], owners.POLICY_LIMIT)
                        owners._bounded_pin(old_policy, special['expected_old_policy_sha256'], owners.POLICY_LIMIT)
                        consent = _read(special['consent'], LIMIT)
                        authorization = (old_policy, consent, special['expected_consent_sha256'])
                    document = store.apply(inputs, settings, policy, claims, authorization=authorization, **args)
            if command != 'authorize':
                raw = _canonical(document)+b'\n'
            _publish(output, raw)
            result = dict(status='host_transfer_'+command+'_created', output_sha256=owners._sha(raw))
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: host transfer failed; preserve private inputs, state and independent pins. '
              'Apply may have committed before receipt publication failed.', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
