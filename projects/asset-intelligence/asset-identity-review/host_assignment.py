"""Retain operator-selected host review assignments in one private local journal."""

import argparse
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

import host_responsibility as owners
from asset_review import _canonical, _digest, _exact, _label, _publish, _read
from source_review import _parse

MAX_DATABASE_BYTES = 8 * 1024 * 1024
MAX_EVENTS = 1000
APPLICATION_ID = 0x4C484131
ZERO = '0' * 64
TABLE = '''CREATE TABLE assignment_event (
 sequence INTEGER PRIMARY KEY,
 assignment_sha256 TEXT NOT NULL UNIQUE,
 record_json TEXT NOT NULL
)'''
IDENTITY = ('scope', 'namespace', 'audience', 'source_review_sha256', 'group_id')
EVIDENCE = ('group_sha256', 'owner_id', 'key_id', 'policy_sha256', 'acceptance_sha256', 'roster_sha256')
FIELDS = ('schema_version', 'purpose', *IDENTITY, *EVIDENCE, 'revision', 'predecessor_sha256')


def _pin(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        raise ValueError('exact independently selected assignment digest required')


def _parent(path):
    if os.name != 'posix' or not path.is_absolute():
        raise ValueError('absolute private POSIX path required')
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('owned mode0700 parent required')
    finally:
        os.close(fd)


class HostAssignments:
    application_id = APPLICATION_ID
    version = 1
    purpose = 'lab-host-review-assignment-v1'
    extra_fields = ()
    consent_required = False

    def __init__(self, path):
        self.path = Path(path); self._check()

    def _check(self):
        _parent(self.path)
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or
                stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_DATABASE_BYTES):
            raise ValueError('bounded private single-link journal required')

    @classmethod
    def create(cls, path):
        path = Path(path); _parent(path)
        if any(os.path.lexists(str(path)+s) for s in ('', '-journal', '-wal', '-shm')):
            raise ValueError('new journal path without sidecars required')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path)) as connection:
            connection.execute('PRAGMA journal_mode=DELETE')
            connection.execute('PRAGMA page_size=4096')
            with connection:
                connection.execute(TABLE)
                connection.execute('PRAGMA user_version='+str(cls.version))
                connection.execute('PRAGMA application_id='+str(cls.application_id))
        return cls(path)

    @contextmanager
    def _connection(self, write=False):
        self._check()
        with closing(sqlite3.connect(self.path.as_uri()+('?mode=rw' if write else '?mode=ro'),
                                     uri=True, timeout=2)) as connection:
            connection.execute('PRAGMA trusted_schema=OFF')
            connection.execute('PRAGMA synchronous=FULL')
            if not write: connection.execute('PRAGMA query_only=ON')
            with connection:
                connection.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
                if (connection.execute('PRAGMA application_id').fetchone() != (self.application_id,) or
                        connection.execute('PRAGMA user_version').fetchone() != (self.version,) or
                        connection.execute('PRAGMA journal_mode').fetchone() != ('delete',) or
                        connection.execute('PRAGMA page_size').fetchone() != (4096,) or
                        connection.execute("SELECT type,name,sql FROM sqlite_master WHERE "
                            "name NOT GLOB 'sqlite_*' ORDER BY name").fetchall() !=
                        [('table', 'assignment_event', TABLE)] or
                        connection.execute('PRAGMA quick_check').fetchall() != [('ok',)]):
                    raise ValueError('journal profile or schema differs')
                if write: connection.execute('PRAGMA max_page_count='+str(MAX_DATABASE_BYTES//4096))
                yield connection

    @classmethod
    def _history(cls, connection):
        rows = connection.execute('SELECT sequence,assignment_sha256,record_json '
            'FROM assignment_event ORDER BY sequence LIMIT ?', (MAX_EVENTS+1,)).fetchall()
        if len(rows) > MAX_EVENTS: raise ValueError('assignment history bound exceeded')
        heads = {}; acceptances = set()
        for expected, (sequence, pin, raw) in enumerate(rows, 1):
            if sequence != expected or type(raw) is not str or len(raw.encode()) > 4096:
                raise ValueError('invalid journal sequence or record bound')
            value = _parse(raw.encode()); _exact(value, (*FIELDS, *cls.extra_fields)); _pin(pin)
            if (type(value['schema_version']) is not int or value['schema_version'] != cls.version or
                    value['purpose'] != cls.purpose or
                    value['scope'] not in ('synthetic', 'owned', 'authorized') or
                    type(value['revision']) is not int or not 1 <= value['revision'] <= MAX_EVENTS):
                raise ValueError('invalid assignment record')
            for field in ('namespace','audience','owner_id','key_id'): _label(value[field])
            for field in ('source_review_sha256','group_id','group_sha256','policy_sha256',
                          'acceptance_sha256','roster_sha256','predecessor_sha256'): _pin(value[field])
            identity = tuple(value[k] for k in IDENTITY); previous = heads.get(identity)
            cls._check_extension(value, previous)
            if (raw.encode() != _canonical(value) or pin != _digest(value) or
                    value['revision'] != (previous['revision']+1 if previous else 1) or
                    value['predecessor_sha256'] != (_digest(previous) if previous else ZERO) or
                    value['acceptance_sha256'] in acceptances or
                    previous is not None and (value['group_sha256'] != previous['group_sha256'] or
                        value['policy_sha256'] == previous['policy_sha256'] or
                        (value['owner_id'],value['key_id']) == (previous['owner_id'],previous['key_id']))):
                raise ValueError('assignment history linkage differs')
            heads[identity] = value; acceptances.add(value['acceptance_sha256'])
        return rows, heads, acceptances

    def inspect(self):
        with self._connection() as connection:
            rows, heads, _ = self._history(connection)
        return dict(schema_version=self.version, report_type='host-review-assignment-heads', event_count=len(rows),
            assignments=[dict(record=v, assignment_sha256=_digest(v)) for _,v in sorted(heads.items())],
            historical_signatures_reverified=False, global_exclusivity_verified=False,
            storage_rollback_protection=False, asset_ownership_verified=False)

    @staticmethod
    def _check_extension(record, previous):
        pass

    @staticmethod
    def _authorization_record(authorization):
        if authorization is not None:
            raise ValueError('this journal does not accept transfer authorization')
        return {}

    @staticmethod
    def _authorize(record, previous, authorization, settings):
        pass

    def candidate(self, inputs, settings, policy, claims, *, group_id, expected_revision,
              expected_assignment_sha256, **options):
        _pin(expected_assignment_sha256); _pin(group_id)
        if type(expected_revision) is not int or not 0 <= expected_revision < MAX_EVENTS:
            raise ValueError('explicit predecessor revision required')
        # Reproduce every original source signature, owner policy and acceptance before database access.
        roster = owners.review(inputs, settings, policy, claims, **options)
        row = next((g for g in roster['groups'] if g['group_id'] == group_id), None)
        if row is None or row['state'] != 'accepted_review_responsibility':
            raise ValueError('selected exact group needs a verified owner acceptance')
        claim = next(c for c in _parse(claims)['claims'] if c['group_id'] == group_id)
        record = dict(schema_version=self.version, purpose=self.purpose,
            **{k:roster[k] for k in ('scope','namespace','audience','source_review_sha256')},
            group_id=group_id, group_sha256=row['group_sha256'], owner_id=row['owner_id'],
            key_id=claim['key_id'], policy_sha256=roster['policy_sha256'],
            acceptance_sha256=row['acceptance_sha256'], roster_sha256=_digest(roster),
            revision=expected_revision+1, predecessor_sha256=expected_assignment_sha256)
        return record, roster

    def apply(self, inputs, settings, policy, claims, *, group_id, expected_revision,
              expected_assignment_sha256, authorization=None, **options):
        record, roster = self.candidate(inputs, settings, policy, claims, group_id=group_id,
            expected_revision=expected_revision, expected_assignment_sha256=expected_assignment_sha256, **options)
        record.update(self._authorization_record(authorization))
        if len(_canonical(record)) > 4096:
            raise ValueError('assignment record bound exceeded')
        identity = tuple(record[k] for k in IDENTITY); pin = _digest(record)
        with self._connection(write=True) as connection:
            rows, heads, used = self._history(connection); prior = heads.get(identity)
            selected = next((_parse(raw.encode()) for _, digest, raw in rows
                             if digest == expected_assignment_sha256), None)
            self._authorize(record, selected, authorization, settings)
            if prior == record:
                inserted = False
            else:
                if ((prior['revision'] if prior else 0) != expected_revision or
                        (_digest(prior) if prior else ZERO) != expected_assignment_sha256):
                    raise ValueError('selected predecessor is stale or differs')
                if prior is not None and (prior['policy_sha256'] == record['policy_sha256'] or
                        (prior['owner_id'],prior['key_id']) == (record['owner_id'],record['key_id'])):
                    raise ValueError('transfer requires a changed selected policy and owner/key')
                if record['acceptance_sha256'] in used or len(rows) >= MAX_EVENTS:
                    raise ValueError('acceptance reused or history capacity reached')
                connection.execute('INSERT INTO assignment_event VALUES(?,?,?)',
                    (len(rows)+1, pin, _canonical(record).decode()))
                inserted = True
        return dict(status='host_review_assignment_recorded', assignment_sha256=pin,
            revision=record['revision'], inserted=inserted,
            group_count=len(roster['groups']), pending_or_blocked_group_count=roster['pending_or_blocked_group_count'],
            predecessor_checked=True, owner_release_verified=self.consent_required and record['revision'] > 1,
            global_exclusivity_verified=False, storage_rollback_protection=False,
            asset_ownership_verified=False, remediation_performed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('init','inspect','apply'):
        sub = commands.add_parser(name, allow_abbrev=False); sub.add_argument('database', type=Path)
        if name == 'init': continue
        sub.add_argument('--output', type=Path, required=True)
        if name == 'inspect': continue
        sub.add_argument('sources', nargs='+', type=Path)
        for field in ('requirements','authority','bundle','policy','claims'):
            sub.add_argument('--'+field, type=Path, required=True)
            sub.add_argument('--expected-'+field+'-sha256', required=True)
        for field in ('scope','namespace','at','audience','group-id','expected-assignment-sha256'):
            sub.add_argument('--'+field, required=True)
        sub.add_argument('--expected-revision', type=int, required=True)
    args = vars(parser.parse_args(argv)); command = args.pop('command')
    try:
        database = args.pop('database')
        if command == 'init':
            HostAssignments.create(database); result = dict(status='host_assignment_journal_initialized')
        else:
            output = args.pop('output'); _parent(output)
            if command == 'inspect': document = HostAssignments(database).inspect()
            else:
                if not 2 <= len(args['sources']) <= 8: raise ValueError('complete source set required')
                inputs = ([_read(p) for p in args.pop('sources')], *(_read(args.pop(k), limit)
                    for k,limit in (('requirements',owners.auth.MAX_REQUIREMENTS_BYTES),
                        ('authority',owners.auth.AUTHORITY_LIMIT),('bundle',owners.auth.BUNDLE_LIMIT))))
                settings = {k:args.pop(k) for k in ('expected_requirements_sha256',
                    'expected_authority_sha256','expected_bundle_sha256','scope','namespace','at')}
                policy = _read(args.pop('policy'),owners.POLICY_LIMIT)
                claims = _read(args.pop('claims'),owners.CLAIMS_LIMIT)
                document = HostAssignments(database).apply(inputs,settings,policy,claims,**args)
            raw = _canonical(document)+b'\n'; _publish(output, raw)
            result = dict(status='host_assignment_'+command+'_created', output_sha256=owners._sha(raw))
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: host assignment failed; preserve private state, originals and selected predecessor. '
              'Assignment may have committed before output failed.',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True)); return 0


if __name__ == '__main__': raise SystemExit(main())
