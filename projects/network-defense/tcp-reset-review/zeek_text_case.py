"""Reproduce a combined TCP case directly from an original saved Zeek text log."""

import argparse
import json
from pathlib import Path
import sys

import application_context as application
import capture_quality as quality
import evidence_case as case
import tcp_reset_review as reset
import zeek_text_review as text

MAX_REPORT_BYTES = 72 * 1024 * 1024


def review_text_case(source, context, loss, *, expected_source_sha256,
                     expected_context_sha256, expected_loss_sha256, **settings):
    # Independent original pins precede conversion or interpretation of any input.
    for raw, pin, limit in ((source, expected_source_sha256, reset.MAX_BYTES),
            (context, expected_context_sha256, application.MAX_CONTEXT_BYTES),
            (loss, expected_loss_sha256, quality.MAX_LOSS_BYTES)):
        quality._pin(raw, pin, limit)
    derived, originals, compressed, expanded = text._convert_text(
        source, expected_input_sha256=expected_source_sha256)
    combined = case.review_case(derived, context, loss,
        expected_source_sha256=quality._digest(derived),
        expected_context_sha256=expected_context_sha256,
        expected_loss_sha256=expected_loss_sha256, **settings)
    connections = []
    for row in combined['finding_connections']:
        original = originals[row['connection_line'] - 1]
        connections.append(dict(row, derived_connection_line=row['connection_line'], **original))
    root = Path(__file__).parent
    models = {name:quality._digest((root/name).read_bytes()) for name in
              ('zeek_text_case.py', 'zeek_text_review.py', 'verify_report.py',
               'evidence_case.py', 'application_context.py', 'capture_quality.py', 'tcp_reset_review.py')}
    importer = Path(text.import_conn_log.__code__.co_filename)
    models['trusted_zeek_tsv_importer'] = quality._digest(importer.read_bytes())
    result = dict(schema_version=1, report_type='original-zeek-tcp-evidence-case',
        source_sha256=expected_source_sha256, compression='gzip' if compressed else 'none',
        input_bytes=len(source), expanded_bytes=expanded, derived_bytes=len(derived),
        model_sha256=quality._digest(quality._canonical(models)), connection_case=combined,
        original_finding_connections=connections, findings_suppressed=0,
        source_authenticity_verified=False, sensor_association_verified=False,
        collection_completeness_verified=False, clock_alignment_verified=False, reset_cause_verified=False,
        interpretation='The exact original plain/gzip text is converted in memory by the trusted checkout '
            'importer. The unchanged combined case uses derived JSONL line numbers; separate original '
            'references identify decompressed text lines. Supplied application and capture claims remain '
            'unverified associations. No finding or missing state is suppressed, resolved or treated as '
            'independent corroboration. Byte reproduction does not establish source truth or reset cause.')
    if len(quality._canonical(result)) + 1 > MAX_REPORT_BYTES:
        raise ValueError('original-text evidence case exceeds bound')
    return result


def _summary(report, status, digest):
    result = case._summary(report['connection_case'], status, digest)
    return dict(result, source_sha256=report['source_sha256'], compression=report['compression'],
                original_evidence_references=len(report['original_finding_connections']),
                source_authenticity_verified=False, collection_completeness_verified=False)


def verify_text_case(source, context, loss, report, *, expected_report_sha256, **settings):
    quality._pin(report, expected_report_sha256, MAX_REPORT_BYTES)
    expected = review_text_case(source, context, loss, **settings)
    retained = json.loads(report.decode('utf-8'), object_pairs_hook=reset._pairs,
                          parse_constant=reset._constant)
    if quality._canonical(retained) != quality._canonical(expected):
        raise ValueError('complete original-text evidence case did not reproduce')
    return _summary(expected, 'zeek_text_evidence_case_reproduced', expected_report_sha256)


def exercise():
    root = Path(__file__).parent/'examples'
    source, context, loss = [(root/name).read_bytes() for name in
                            ('connections.log', 'application-context.json', 'capture-loss.jsonl')]
    settings = dict(scope='synthetic', peer='fixture-worker', min_resets=3, window_seconds=60,
        context_skew_seconds=2, expected_source_sha256=quality._digest(source),
        expected_context_sha256=quality._digest(context), expected_loss_sha256=quality._digest(loss))
    report = quality._canonical(review_text_case(source, context, loss, **settings)) + b'\n'
    result = verify_text_case(source, context, loss, report,
        expected_report_sha256=quality._digest(report), **settings)
    if (result['finding_count'], result['original_evidence_references'],
            result['matched_application_connections'], result['missing_application_connections']) != (1,3,2,1):
        raise ValueError('original-text evidence exercise counts differ')
    return dict(result, status='zeek_text_evidence_case_exercise_passed')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True); commands.add_parser('demo')
    for name in ('review', 'verify'):
        sub = commands.add_parser(name, allow_abbrev=False)
        for field in ('source', 'context', 'loss'):
            sub.add_argument(field, type=Path)
            sub.add_argument('--expected-' + field + '-sha256', required=True)
        sub.add_argument('--scope', choices=('synthetic', 'owned', 'authorized'), required=True)
        sub.add_argument('--peer', required=True)
        for field in ('min-resets', 'window-seconds', 'context-skew-seconds'):
            sub.add_argument('--'+field, type=int, required=True)
        if name == 'review': sub.add_argument('--output', type=Path, required=True)
        else:
            sub.add_argument('report', type=Path)
            sub.add_argument('--expected-report-sha256', required=True)
    args = vars(parser.parse_args(argv)); command = args.pop('command')
    try:
        if command == 'demo': result = exercise()
        else:
            inputs = [quality._read(args.pop(field), limit) for field, limit in
                      (('source', reset.MAX_BYTES), ('context', application.MAX_CONTEXT_BYTES),
                       ('loss', quality.MAX_LOSS_BYTES))]
            if command == 'verify':
                report = quality._read(args.pop('report'), MAX_REPORT_BYTES)
                result = verify_text_case(*inputs, report, **args)
            else:
                output = args.pop('output'); report = review_text_case(*inputs, **args)
                raw = quality._canonical(report) + b'\n'
                reset._publish(output, raw.decode('utf-8'))
                result = _summary(report, 'zeek_text_evidence_case_created', quality._digest(raw))
    except (OSError, EOFError, ValueError, TypeError, KeyError, UnicodeError, RecursionError,
            OverflowError, StopIteration):
        print('error: original-text evidence case failed; check private originals, pins and settings', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__': raise SystemExit(main())
