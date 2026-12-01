"""Review application and capture claims together against one pinned connection export."""

import argparse
import json
from pathlib import Path
import sys

import application_context as application
import capture_quality as quality
import tcp_reset_review as reset

MAX_REPORT_BYTES = 64 * 1024 * 1024


def review_case(source, context, loss, *, expected_source_sha256, expected_context_sha256,
                expected_loss_sha256, scope, peer, min_resets, window_seconds, context_skew_seconds):
    common = dict(expected_source_sha256=expected_source_sha256, scope=scope,
                  min_resets=min_resets, window_seconds=window_seconds)
    app = application.review_context(source, context, expected_context_sha256=expected_context_sha256,
                                    context_skew_seconds=context_skew_seconds, **common)
    capture = quality.review_quality(source, loss, expected_loss_sha256=expected_loss_sha256,
                                     peer=peer, **common)
    if app['reset_review'] != capture['reset_review']:
        raise ValueError('native reviews selected different reset evidence')
    connections = []
    for index, finding in enumerate(app['findings']):
        measurements = capture['finding_quality'][index]['evidence']
        for item, measurement in zip(finding['evidence'], measurements, strict=True):
            if item['uid'] != measurement['uid'] or item['line'] != measurement['connection_line']:
                raise ValueError('native review references differ')
            connections.append(dict(finding_record=index+1, connection_line=item['line'],
                uid=item['uid'], application_context=item['application_context'],
                capture_signal=measurement['signal'], measurement_line=measurement['measurement_line']))
    models = {name:quality._digest((Path(__file__).parent/name).read_bytes()) for name in
              ('evidence_case.py', 'application_context.py', 'capture_quality.py', 'tcp_reset_review.py')}
    result = dict(schema_version=1, report_type='tcp-reset-evidence-case',
        model_sha256=quality._digest(quality._canonical(models)),
        application_review=app, capture_quality_review=capture, finding_connections=connections,
        findings_suppressed=0, association_verified=False, clock_alignment_verified=False,
        reset_cause_verified=False,
        interpretation='One source and common review settings bind both native reviews. The combined '
            'connection view retains supplied claims and original references, not independent corroboration. '
            'UID, peer association, clock alignment, collection completeness and reset cause remain '
            'unverified. Missing application or measurement evidence is not a benign verdict.')
    if len(quality._canonical(result)) + 1 > MAX_REPORT_BYTES:
        raise ValueError('evidence case exceeds bound')
    return result


def _summary(report, status, digest):
    app = report['application_review']; capture = report['capture_quality_review']
    return dict(status=status, report_sha256=digest, finding_count=len(app['findings']),
        finding_connection_count=len(report['finding_connections']),
        matched_application_connections=app['matched_finding_connections'],
        missing_application_connections=app['missing_finding_connections'],
        capture_signal_counts=capture['finding_connection_signal_counts'], findings_suppressed=0,
        association_verified=False, clock_alignment_verified=False, reset_cause_verified=False)


def verify_case(source, context, loss, report, *, expected_report_sha256, **settings):
    quality._pin(report, expected_report_sha256, MAX_REPORT_BYTES)
    expected = review_case(source, context, loss, **settings)
    received = json.loads(report.decode('utf-8'), object_pairs_hook=reset._pairs, parse_constant=reset._constant)
    if quality._canonical(received) != quality._canonical(expected):
        raise ValueError('complete evidence case did not reproduce')
    return _summary(expected, 'tcp_reset_evidence_case_reproduced', expected_report_sha256)


def exercise():
    root = Path(__file__).parent/'examples'
    source, context, loss = [(root/name).read_bytes() for name in
                            ('connections.jsonl', 'application-context.json', 'capture-loss.jsonl')]
    settings = dict(scope='synthetic', peer='fixture-worker', min_resets=3, window_seconds=60,
        context_skew_seconds=2, expected_source_sha256=quality._digest(source),
        expected_context_sha256=quality._digest(context), expected_loss_sha256=quality._digest(loss))
    report = quality._canonical(review_case(source, context, loss, **settings)) + b'\n'
    result = verify_case(source, context, loss, report, expected_report_sha256=quality._digest(report), **settings)
    if (result['finding_count'], result['finding_connection_count'], result['matched_application_connections'],
            result['missing_application_connections']) != (1, 3, 2, 1):
        raise ValueError('synthetic combined case counts differ')
    return dict(result, status='tcp_reset_evidence_case_exercise_passed')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True); commands.add_parser('demo')
    for command in ('review', 'verify'):
        selected = commands.add_parser(command, allow_abbrev=False)
        for field in ('source', 'context', 'loss'):
            selected.add_argument(field, type=Path)
            selected.add_argument('--expected-'+field+'-sha256', required=True)
        selected.add_argument('--scope', choices=('synthetic', 'owned', 'authorized'), required=True)
        selected.add_argument('--peer', required=True)
        for field in ('min-resets', 'window-seconds', 'context-skew-seconds'):
            selected.add_argument('--'+field, type=int, required=True)
        if command == 'review': selected.add_argument('--output', type=Path, required=True)
        else:
            selected.add_argument('report', type=Path)
            selected.add_argument('--expected-report-sha256', required=True)
    args = vars(parser.parse_args(argv)); command = args.pop('command')
    try:
        if command == 'demo': result = exercise()
        else:
            inputs = [quality._read(args.pop(field), limit) for field, limit in
                      (('source', reset.MAX_BYTES), ('context', application.MAX_CONTEXT_BYTES),
                       ('loss', quality.MAX_LOSS_BYTES))]
            if command == 'verify':
                report = quality._read(args.pop('report'), MAX_REPORT_BYTES)
                result = verify_case(*inputs, report, **args)
            else:
                output = args.pop('output'); report = review_case(*inputs, **args)
                data = quality._canonical(report) + b'\n'
                reset._publish(output, data.decode('utf-8'))
                result = _summary(report, 'tcp_reset_evidence_case_created', quality._digest(data))
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: TCP evidence case failed; check private originals, independent pins and review settings', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__': raise SystemExit(main())
