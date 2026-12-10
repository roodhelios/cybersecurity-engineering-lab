"""Compare complete consent-required host history against an independently retained pin."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

import host_responsibility as owners
from asset_review import _canonical, _publish
from host_assignment import _parent
from host_transfer import ConsentedHostAssignments

LIMIT = 4096
DOMAIN = b'lab-consented-host-assignment-history:v2\x00'


def build_checkpoint(journal_path):
    journal = ConsentedHostAssignments(journal_path)
    # Rows and heads come from one validated, read-only SQLite transaction.
    with journal._connection() as connection:
        rows, heads, _ = journal._history(connection)
    return dict(schema_version=1, checkpoint_type='consented-host-assignment-history',
        journal_version=2, event_count=len(rows), assignment_count=len(heads),
        history_sha256=hashlib.sha256(DOMAIN+_canonical(rows)).hexdigest())


def _render(checkpoint):
    raw = _canonical(checkpoint)+b'\n'
    if len(raw) > LIMIT:
        raise ValueError('checkpoint exceeds bound')
    return raw


def _summary(checkpoint, raw, status):
    return dict(status=status, checkpoint_sha256=owners._sha(raw),
        event_count=checkpoint['event_count'], assignment_count=checkpoint['assignment_count'],
        historical_signatures_reverified=False, current_authority_reverified=False,
        latest_checkpoint_verified=False, global_exclusivity_verified=False,
        asset_ownership_verified=False)


def create_checkpoint(journal_path, output):
    output = Path(output)
    _parent(output)
    if os.path.lexists(output):
        raise ValueError('new private checkpoint output required')
    checkpoint = build_checkpoint(journal_path)
    raw = _render(checkpoint)
    _publish(output, raw)
    return _summary(checkpoint, raw, 'host_history_checkpoint_created')


def verify_checkpoint(journal_path, raw, *, expected_sha256):
    # Verify the independent byte pin before SQLite access or checkpoint interpretation.
    owners._bounded_pin(raw, expected_sha256, LIMIT)
    checkpoint = build_checkpoint(journal_path)
    if raw != _render(checkpoint):
        raise ValueError('complete consent-required host history differs')
    return dict(_summary(checkpoint, raw, 'host_history_checkpoint_matched'), selected_history_matched=True)


def _read_checkpoint(path):
    path = Path(path)
    _parent(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or
                stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= LIMIT):
            raise ValueError('bounded private single-link checkpoint required')
        raw = source.read(LIMIT+1)
    if len(raw) > LIMIT:
        raise ValueError('checkpoint exceeds bound')
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for command in ('create', 'verify'):
        sub = commands.add_parser(command, allow_abbrev=False)
        sub.add_argument('journal', type=Path)
        if command == 'create': sub.add_argument('--output', type=Path, required=True)
        else:
            sub.add_argument('--checkpoint', type=Path, required=True)
            sub.add_argument('--expected-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from demo_host_history_checkpoint import exercise
            result = exercise()
        elif args.command == 'create':
            result = create_checkpoint(args.journal, args.output)
        else:
            result = verify_checkpoint(args.journal, _read_checkpoint(args.checkpoint),
                                       expected_sha256=args.expected_sha256)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: host history checkpoint failed; preserve private journal and independently selected pin',
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__': raise SystemExit(main())
