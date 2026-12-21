"""Create and replay a correlation review bound to one exact saved JSONL file."""

import argparse
import gzip
import hashlib
from io import BytesIO, StringIO
from itertools import islice
import json
from pathlib import Path
import re
import sys
import zlib

from .correlation_cli import correlate_jsonl
from .evidence_verify import MAX_REPORT_BYTES, _canonical, _unique
from .jsonl_source import DEFAULT_INPUT_BYTES
from .zeek_review import _publish, _read

SCOPES = ('synthetic', 'owned', 'authorized')


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _pin(data, expected, limit):
    if (type(data) is not bytes or len(data) > limit or type(expected) is not str or
            re.fullmatch('[0-9a-f]{64}', expected) is None or _sha(data) != expected):
        raise ValueError('bounded bytes must match independent SHA-256')


def _expand(data):
    compressed = data.startswith(b'\x1f\x8b')
    if not compressed:
        return data, False
    with gzip.GzipFile(fileobj=BytesIO(data)) as stream:
        expanded = stream.read(DEFAULT_INPUT_BYTES + 1)
    if len(expanded) > DEFAULT_INPUT_BYTES:
        raise ValueError('expanded input exceeds 16 MiB')
    return expanded, True


def _build_review(data, *, expected_input_sha256, scope, include_source_counts=False):
    _pin(data, expected_input_sha256, DEFAULT_INPUT_BYTES)
    if scope not in SCOPES:
        raise ValueError('explicit input scope required')
    expanded, compressed = _expand(data)
    with StringIO(expanded.decode('utf-8'), newline=None) as source:
        report = correlate_jsonl(source, include_evidence=True, include_source_counts=include_source_counts)
    counts = report.pop('events_by_source', {})
    return dict(schema_version=1, report_type='original-jsonl-correlation-review', scope=scope,
        input_sha256=expected_input_sha256, input_bytes=len(data), expanded_bytes=len(expanded),
        compression='gzip' if compressed else 'none', correlation=report), counts


def build_review(data, *, expected_input_sha256, scope):
    return _build_review(data, expected_input_sha256=expected_input_sha256, scope=scope)[0]


def _verify_review(data, report_data, *, expected_input_sha256, expected_report_sha256, scope,
                   include_source_counts=False):
    _pin(report_data, expected_report_sha256, MAX_REPORT_BYTES)
    expected, counts = _build_review(data, expected_input_sha256=expected_input_sha256, scope=scope,
                                     include_source_counts=include_source_counts)
    retained = json.loads(report_data.decode('utf-8'), object_pairs_hook=_unique)
    if _canonical(retained) != _canonical(expected):
        raise ValueError('complete report does not reproduce')
    return expected, counts


def verify_review(data, report_data, *, expected_input_sha256, expected_report_sha256, scope):
    return _verify_review(data, report_data, expected_input_sha256=expected_input_sha256,
                          expected_report_sha256=expected_report_sha256, scope=scope)[0]


def trace_review_line(data, report_data, *, original_line, **settings):
    """Return the exact saved text line only if the replayed report cites it."""
    if type(original_line) is not int or original_line < 1:
        raise ValueError('positive source line required')
    report = verify_review(data, report_data, **settings)
    if not any(row['line_number'] == original_line
               for finding in report['correlation']['findings'] for row in finding['evidence']):
        raise ValueError('line is not cited by a reproduced finding')
    expanded, _ = _expand(data)
    # Keep line endings, but count physical lines just as the normalizer does.
    with StringIO(expanded.decode('utf-8'), newline='') as source:
        line = next(islice(source, original_line - 1, original_line), None)
    if line is None:
        raise ValueError('reproduced line is missing')
    result = line.encode('utf-8')
    return result, dict(status='finding_line_traced', line_number=original_line,
        line_sha256=_sha(result), report_sha256=settings['expected_report_sha256'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('create', allow_abbrev=False)
    verify = commands.add_parser('verify', allow_abbrev=False)
    trace = commands.add_parser('trace', allow_abbrev=False)
    for command in (create, verify, trace):
        command.add_argument('input', type=Path)
        command.add_argument('--expected-input-sha256', required=True)
        command.add_argument('--scope', choices=SCOPES, required=True)
        if command is not trace:
            command.add_argument('--source-counts', action='store_true',
                             help='include parsed sensor counts in stdout, outside the saved report')
    create.add_argument('--output', type=Path, required=True)
    for command in (verify, trace):
        command.add_argument('report', type=Path)
        command.add_argument('--expected-report-sha256', required=True)
    trace.add_argument('--line', type=int, required=True)
    trace.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        data = _read(args.input, DEFAULT_INPUT_BYTES)
        if args.command == 'trace':
            row, summary = trace_review_line(data, _read(args.report, MAX_REPORT_BYTES),
                original_line=args.line, expected_input_sha256=args.expected_input_sha256,
                expected_report_sha256=args.expected_report_sha256, scope=args.scope)
            _publish(args.output, row)
            print(json.dumps(summary, sort_keys=True))
            return 0
        settings = dict(expected_input_sha256=args.expected_input_sha256, scope=args.scope,
                        include_source_counts=args.source_counts)
        if args.command == 'create':
            report, counts = _build_review(data, **settings)
            rendered = (_canonical(report) + '\n').encode('utf-8')
            if len(rendered) > MAX_REPORT_BYTES:
                raise ValueError('report exceeds 16 MiB')
            _publish(args.output, rendered)
            report_pin = _sha(rendered)
        else:
            report_pin = args.expected_report_sha256
            report, counts = _verify_review(data, _read(args.report, MAX_REPORT_BYTES),
                expected_report_sha256=report_pin, **settings)
        summary = dict(status='created' if args.command == 'create' else 'reproduced',
            report_sha256=report_pin, events_read=report['correlation']['events_read'],
            finding_count=report['correlation']['finding_count'])
        if args.source_counts:
            summary['events_by_source'] = counts
        print(json.dumps(summary, sort_keys=True))
        return 0
    except (ValueError, OSError, EOFError, zlib.error, RecursionError, OverflowError):
        print('error: original JSONL review failed; check bounds, pins, scope and paths', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
