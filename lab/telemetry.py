"""Root access to the existing bounded original-log review contracts."""

import hashlib
import importlib
import json
from pathlib import Path
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT/'projects/detection-engineering/event-normalizer/src'
ADAPTERS = {'jsonl':'jsonl_review', 'zeek-text':'zeek_review'}
LIMIT = 16 * 1024 * 1024


def _adapter(name):
    if name not in ADAPTERS: raise ValueError('explicit telemetry format required')
    sys.path.insert(0, str(SOURCE))
    try:
        return importlib.import_module('event_normalizer.'+ADAPTERS[name])
    finally:
        sys.path.remove(str(SOURCE))


def run(args):
    try:
        from_adapter = _adapter(args.input_format)
        # Both existing formats share the same bounded no-follow reader/publisher.
        io = _adapter('zeek-text')
        pins = _adapter('jsonl')
        data = io._read(args.input, LIMIT)
        pins._pin(data, args.expected_input_sha256, LIMIT)
        settings = dict(scope=args.scope)
        if args.input_format == 'jsonl': settings['expected_input_sha256'] = args.expected_input_sha256
        if args.telemetry_command == 'references':
            raw = io._read(args.report, LIMIT)
            pins._pin(raw, args.expected_report_sha256, LIMIT)
            checked = from_adapter.verify_review(data, raw,
                expected_report_sha256=args.expected_report_sha256, **settings)
            # Text verification returns a receipt; only parse the now-reproduced report.
            report = checked if args.input_format == 'jsonl' else json.loads(raw)
            rows = []
            for finding_index, finding in enumerate(report['correlation']['findings'], 1):
                for reference_index, reference in enumerate(finding['evidence'], 1):
                    rows.append(dict(finding_index=finding_index, reference_index=reference_index,
                        original_line=reference['line_number'] if args.input_format == 'jsonl'
                                      else reference['original_line_number'],
                        event_position=reference['line_number']))
            listing = dict(schema_version=1, input_format=args.input_format,
                input_sha256=args.expected_input_sha256, report_sha256=args.expected_report_sha256,
                finding_count=report['correlation']['finding_count'], references=rows,
                source_authenticated=False, sensor_execution_verified=False)
            rendered = (json.dumps(listing, sort_keys=True, indent=2)+'\n').encode('utf-8')
            if len(rendered) > LIMIT: raise ValueError('reference listing exceeds bound')
            io._publish(args.output, rendered)
            print(json.dumps(dict(status='telemetry_references_created',
                reference_count=len(rows), finding_count=listing['finding_count'],
                output_sha256=hashlib.sha256(rendered).hexdigest(),
                source_authenticated=False, sensor_execution_verified=False), sort_keys=True))
            return 0
        if args.telemetry_command == 'trace':
            raw = io._read(args.report, LIMIT)
            pins._pin(raw, args.expected_report_sha256, LIMIT)
            row, receipt = from_adapter.trace_review_line(data, raw, original_line=args.line,
                expected_input_sha256=args.expected_input_sha256, scope=args.scope,
                expected_report_sha256=args.expected_report_sha256)
            io._publish(args.output, row)
            summary = dict(status='telemetry_finding_line_traced', input_format=args.input_format,
                input_sha256=args.expected_input_sha256, report_sha256=args.expected_report_sha256,
                line_number=receipt['line_number'], line_sha256=receipt['line_sha256'],
                source_authenticated=False, sensor_execution_verified=False)
            print(json.dumps(summary, sort_keys=True)); return 0
        if args.telemetry_command == 'create':
            report = from_adapter.build_review(data, **settings)
            if args.input_format == 'jsonl':
                raw = (from_adapter._canonical(report)+'\n').encode('utf-8')
            else:
                raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False)+'\n').encode('utf-8')
            if len(raw) > LIMIT: raise ValueError('review report exceeds bound')
            io._publish(args.output, raw)
            counts = report['correlation']; report_pin = hashlib.sha256(raw).hexdigest()
            status = 'telemetry_review_created'
        else:
            raw = io._read(args.report, LIMIT)
            pins._pin(raw, args.expected_report_sha256, LIMIT)
            checked = from_adapter.verify_review(data, raw, expected_report_sha256=args.expected_report_sha256,
                                                **settings)
            counts = checked['correlation'] if args.input_format == 'jsonl' else checked
            report_pin = args.expected_report_sha256; status = 'telemetry_review_reproduced'
        summary = dict(status=status, input_format=args.input_format,
            input_sha256=args.expected_input_sha256, report_sha256=report_pin,
            events_read=counts['events_read'], finding_count=counts['finding_count'],
            source_authenticated=False, sensor_execution_verified=False)
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, EOFError, zlib.error,
            RecursionError, OverflowError, ImportError):
        print('error: telemetry review unavailable; check private inputs, pins, format, scope and output', file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True)); return 0
