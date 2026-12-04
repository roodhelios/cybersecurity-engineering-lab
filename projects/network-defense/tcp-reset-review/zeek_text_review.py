"""Review a saved plain/gzip Zeek text conn.log with original reset-evidence references."""

import argparse
from decimal import Decimal
import gzip
import hashlib
from io import BytesIO, StringIO
import json
from pathlib import Path
import re
import sys
import zlib

import tcp_reset_review as reset
from verify_report import _canonical, _read_report, MAX_REPORT_BYTES

# Load the existing trusted checkout importer, never code supplied with a log.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'detection-engineering'/'event-normalizer'/'src'))
from event_normalizer.zeek_tsv import import_conn_log


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _pin(data, expected, limit):
    if (type(data) is not bytes or not 0 < len(data) <= limit or type(expected) is not str or
            re.fullmatch(r'[0-9a-f]{64}', expected) is None or _digest(data) != expected):
        raise ValueError('selected bytes differ from the independent pin or exceed bounds')


def _convert_text(data, *, expected_input_sha256):
    """Return bounded derived bytes and original references for trusted local workflows."""
    _pin(data, expected_input_sha256, reset.MAX_BYTES)
    expanded = data
    compressed = data.startswith(b'\x1f\x8b')
    if compressed:
        try:
            with gzip.GzipFile(fileobj=BytesIO(data)) as source:
                expanded = source.read(reset.MAX_BYTES+1)
        except zlib.error:
            raise ValueError('invalid compressed connection log') from None
    if len(expanded) > reset.MAX_BYTES:
        raise ValueError('expanded connection log exceeds 8 MiB')
    events = import_conn_log(StringIO(expanded.decode('utf-8')))
    lines = expanded.split(b'\n')
    fields = next(raw.rstrip(b'\r').decode('utf-8').split('\t')[1:]
                  for raw in lines if raw.startswith(b'#fields\t'))
    timestamp_index = fields.index('ts')
    converted, originals = [], []
    for event in events:
        line = event['_zeek_tsv_line']
        raw = lines[line-1]
        if raw.endswith(b'\r'):
            raw = raw[:-1]
        if len(raw) > reset.MAX_LINE_BYTES:
            raise ValueError('original connection row exceeds 64 KiB')
        timestamp = raw.split(b'\t')[timestamp_index].decode('ascii')
        if re.fullmatch(r'[0-9]+(?:\.[0-9]{1,6})?', timestamp) is None:
            raise ValueError('text timestamp must use fixed-point seconds with at most six decimal places')
        # Preserve exact decimal microseconds instead of the importer's float projection.
        selected = {key:value for key,value in event.items() if key not in ('ts','_path','_zeek_tsv_line')}
        body = json.dumps(selected, sort_keys=True, separators=(',', ':'), allow_nan=False)
        converted.append('{"ts":'+format(Decimal(timestamp),'f')+','+body[1:])
        originals.append(dict(original_line=line, original_line_sha256=_digest(raw)))
    derived = ('\n'.join(converted)+'\n').encode('ascii')
    return derived, originals, compressed, len(expanded)


def review_text(data, *, expected_input_sha256, scope, min_resets, window_seconds):
    derived, originals, compressed, expanded_bytes = _convert_text(
        data, expected_input_sha256=expected_input_sha256)
    native = reset.review_bytes(derived, scope=scope, min_resets=min_resets, window_seconds=window_seconds)
    references = []
    for finding_number, finding in enumerate(native['findings'], 1):
        for evidence in finding['evidence']:
            references.append(dict(finding_record=finding_number, converted_line=evidence['line'],
                uid=evidence['uid'], **originals[evidence['line']-1]))
    result = dict(schema_version=1, report_type='original-zeek-tcp-reset-review', scope=scope,
        input_sha256=expected_input_sha256, compression='gzip' if compressed else 'none',
        input_bytes=len(data), expanded_bytes=expanded_bytes, reset_review=native,
        original_finding_references=references,
        interpretation='The existing trusted text importer and unchanged reset rules review these exact '
            'saved bytes. Native evidence identifies derived JSONL lines; the separate reference list '
            'identifies original decompressed text lines. Neither source authenticity, packet evidence, '
            'collection completeness, reset cause nor malicious activity is established.')
    if len(_canonical(result).encode('ascii'))+1 > MAX_REPORT_BYTES:
        raise ValueError('original-log reset report exceeds 16 MiB')
    return result


def _summary(report, status, report_pin):
    return dict(status=status, input_sha256=report['input_sha256'], report_sha256=report_pin,
        compression=report['compression'], record_count=report['reset_review']['record_count'],
        finding_count=len(report['reset_review']['findings']),
        original_evidence_references=len(report['original_finding_references']))


def verify_text(data, report_data, *, expected_report_sha256, **settings):
    _pin(data, settings['expected_input_sha256'], reset.MAX_BYTES)
    _pin(report_data, expected_report_sha256, MAX_REPORT_BYTES)
    retained = json.loads(report_data.decode('utf-8'), object_pairs_hook=reset._pairs, parse_constant=reset._constant)
    expected = review_text(data, **settings)
    if _canonical(retained) != _canonical(expected):
        raise ValueError('complete text-log reset review did not reproduce')
    return _summary(expected, 'zeek_text_reset_review_reproduced', expected_report_sha256)


def exercise():
    data = (Path(__file__).parent/'examples/connections.log').read_bytes()
    selected = dict(expected_input_sha256=_digest(data), scope='synthetic', min_resets=3, window_seconds=60)
    report = (_canonical(review_text(data, **selected))+'\n').encode('ascii')
    result = verify_text(data, report, expected_report_sha256=_digest(report), **selected)
    changed = data.replace(b'#open\t',b'#open\tchanged-')
    try:
        verify_text(changed, report, expected_report_sha256=_digest(report), **selected)
    except ValueError:
        pass
    else:
        raise ValueError('changed original accepted')
    return dict(result, status='zeek_text_reset_exercise_passed', changed_original_rejected=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    create = commands.add_parser('create', allow_abbrev=False)
    verify = commands.add_parser('verify', allow_abbrev=False)
    for command in (create, verify):
        command.add_argument('input', type=Path)
        command.add_argument('--expected-input-sha256', required=True)
        command.add_argument('--scope', required=True, choices=('synthetic','owned','authorized'))
        command.add_argument('--min-resets', required=True, type=int)
        command.add_argument('--window-seconds', required=True, type=int)
    create.add_argument('--output', required=True, type=Path)
    verify.add_argument('report', type=Path)
    verify.add_argument('--expected-report-sha256', required=True)
    args = vars(parser.parse_args(argv)); command = args.pop('command')
    try:
        if command == 'demo':
            result = exercise()
        else:
            data = reset._read(args.pop('input'))
            if command == 'create':
                output = args.pop('output')
                report = review_text(data, **args)
                rendered = _canonical(report)+'\n'; reset._publish(output, rendered)
                result = _summary(report,'zeek_text_reset_review_created',_digest(rendered.encode('ascii')))
            else:
                report = _read_report(args.pop('report'))
                result = verify_text(data, report, **args)
    except (OSError, EOFError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError, StopIteration):
        print('error: text-log reset review failed; check private originals, independent pins and review settings', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
