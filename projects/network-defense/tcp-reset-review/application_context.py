"""Join explicit saved application-context claims without suppressing TCP reset findings."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

import tcp_reset_review as reset

MAX_CONTEXT_BYTES = 2 * 1024 * 1024
MAX_REPORT_BYTES = 24 * 1024 * 1024
OUTCOMES = ('intentional_close', 'upstream_failure', 'unknown')


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _pin(data, expected, limit):
    if (type(data) is not bytes or not 0 < len(data) <= limit or type(expected) is not str or
            re.fullmatch('[0-9a-f]{64}', expected) is None or _digest(data) != expected):
        raise ValueError('bounded bytes and independent pin required')


def _canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(',', ':'))


def _render(value):
    data = (_canonical(value) + '\n').encode('utf-8')
    if len(data) > MAX_REPORT_BYTES: raise ValueError('context review exceeds bound')
    return data


def review_context(source, context, *, expected_source_sha256, expected_context_sha256,
                   scope, min_resets, window_seconds, context_skew_seconds):
    _pin(source, expected_source_sha256, reset.MAX_BYTES)
    _pin(context, expected_context_sha256, MAX_CONTEXT_BYTES)
    if type(context_skew_seconds) is not int or not 0 <= context_skew_seconds <= 300:
        raise ValueError('context skew must be zero to 300 seconds')
    base = reset.review_bytes(source, scope=scope, min_resets=min_resets, window_seconds=window_seconds)
    # Reuse the exact native row validator so original line numbers and microseconds agree.
    lines = source.split(b'\n')
    if lines[-1] == b'': lines.pop()
    rows = {row['uid']: row for number, raw in enumerate(lines, 1)
            for row in [reset._record(raw[:-1] if raw.endswith(b'\r') else raw, number)]}
    value = json.loads(context.decode('utf-8'), object_pairs_hook=reset._pairs,
                       parse_float=reset._decimal, parse_constant=reset._constant)
    if (type(value) is not dict or set(value) != {'schema_version', 'scope', 'records'} or
            type(value['schema_version']) is not int or value['schema_version'] != 1 or
            value['scope'] != scope or type(value['records']) is not list or len(value['records']) > reset.MAX_RECORDS):
        raise ValueError('exact scoped application context required')
    selected = {}
    for index, item in enumerate(value['records']):
        if (type(item) is not dict or set(item) != {'uid', 'observed_ts', 'outcome'} or
                type(item['uid']) is not str or item['uid'] in selected or item['uid'] not in rows or
                type(item['outcome']) is not str or item['outcome'] not in OUTCOMES):
            raise ValueError('unique known connection UID and bounded outcome required')
        row = rows[item['uid']]
        if row['proto'] != 'tcp': raise ValueError('application context must select a TCP connection')
        observed = reset._timestamp(item['observed_ts'])
        if abs(observed - row['ts_us']) > context_skew_seconds * 1000000:
            raise ValueError('application-context observation outside selected skew')
        selected[item['uid']] = dict(context_record_index=index, observed_epoch=reset._epoch(observed),
            outcome_claim=item['outcome'], absolute_skew_microseconds=abs(observed - row['ts_us']))
    findings = []; total_matched = 0; counts = Counter()
    for finding in base['findings']:
        evidence = []
        for item in finding['evidence']:
            claim = selected.get(item['uid'])
            if claim is not None:
                total_matched += 1; counts[claim['outcome_claim']] += 1
            evidence.append(dict(item, application_context=claim))
        findings.append(dict(finding, evidence=evidence))
    total = sum(f['connection_count'] for f in base['findings'])
    return dict(schema_version=1, report_type='tcp-reset-application-context-review', scope=scope,
        source_sha256=expected_source_sha256, context_sha256=expected_context_sha256,
        parameters=dict(base['parameters'], context_skew_seconds=context_skew_seconds),
        reset_review=base, findings=findings, context_record_count=len(selected),
        matched_finding_connections=total_matched, missing_finding_connections=total-total_matched,
        context_outside_selected_findings=len(set(selected) - {e['uid'] for f in base['findings'] for e in f['evidence']}),
        finding_outcome_claim_counts=dict(sorted(counts.items())), context_authenticity_verified=False,
        uid_association_verified=False, reset_cause_verified=False,
        interpretation='Every original reset finding is retained. Null application context means no supplied '
            'context for that selected connection, not a benign or malicious verdict. Outcome labels, UID '
            'associations and observation times are supplied claims, not authenticated application evidence. '
            'No finding is suppressed, resolved or attributed to an attacker or application cause.')


def verify_context(source, context, report, *, expected_report_sha256, **options):
    _pin(report, expected_report_sha256, MAX_REPORT_BYTES)
    expected = review_context(source, context, **options)
    received = json.loads(report.decode('utf-8'), object_pairs_hook=reset._pairs, parse_constant=reset._constant)
    if _canonical(received) != _canonical(expected): raise ValueError('complete context review did not reproduce')
    return dict(status='tcp_reset_context_reproduced', report_sha256=expected_report_sha256,
        source_sha256=expected['source_sha256'], context_sha256=expected['context_sha256'],
        finding_count=len(expected['findings']), matched_finding_connections=expected['matched_finding_connections'],
        missing_finding_connections=expected['missing_finding_connections'], context_authenticity_verified=False,
        uid_association_verified=False, reset_cause_verified=False)


def _read(path, limit):
    if os.name != 'posix': raise ValueError('bounded local inputs require POSIX')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError('bounded nonempty regular input required')
        data = stream.read(limit + 1)
    if len(data) > limit: raise ValueError('input exceeds bound')
    return data


def exercise():
    examples = Path(__file__).resolve().parent / 'examples'
    source, context = (examples/'connections.jsonl').read_bytes(), (examples/'application-context.json').read_bytes()
    options = dict(scope='synthetic', min_resets=3, window_seconds=60, context_skew_seconds=2,
        expected_source_sha256=_digest(source), expected_context_sha256=_digest(context))
    report = _render(review_context(source, context, **options))
    result = verify_context(source, context, report, expected_report_sha256=_digest(report), **options)
    if (result['finding_count'], result['matched_finding_connections'], result['missing_finding_connections']) != (1, 2, 1):
        raise ValueError('synthetic context counts differ')
    return dict(result, status='tcp_reset_context_exercise_passed', findings_suppressed=0,
                synthetic_claims_only=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True); commands.add_parser('demo')
    for name in ('review', 'verify'):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument('source', type=Path); sub.add_argument('context', type=Path)
        for key in ('source', 'context'): sub.add_argument('--expected-'+key+'-sha256', required=True)
        sub.add_argument('--scope', choices=('synthetic', 'owned', 'authorized'), required=True)
        for key in ('min-resets', 'window-seconds', 'context-skew-seconds'):
            sub.add_argument('--'+key, type=int, required=True)
        if name == 'review': sub.add_argument('--output', type=Path, required=True)
        else:
            sub.add_argument('report', type=Path); sub.add_argument('--expected-report-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo': result = exercise()
        else:
            options = {key: getattr(args, key) for key in ('scope', 'min_resets', 'window_seconds',
                'context_skew_seconds', 'expected_source_sha256', 'expected_context_sha256')}
            source, context = _read(args.source, reset.MAX_BYTES), _read(args.context, MAX_CONTEXT_BYTES)
            if args.command == 'verify':
                result = verify_context(source, context, _read(args.report, MAX_REPORT_BYTES),
                    expected_report_sha256=args.expected_report_sha256, **options)
            else:
                report = review_context(source, context, **options); data = _render(report)
                reset._publish(args.output, data.decode('utf-8'))
                result = dict(status='tcp_reset_context_created', report_sha256=_digest(data),
                    finding_count=len(report['findings']), matched_finding_connections=report['matched_finding_connections'],
                    missing_finding_connections=report['missing_finding_connections'], context_authenticity_verified=False)
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: TCP reset context review failed; check private originals, independent pins and selected bounds', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
