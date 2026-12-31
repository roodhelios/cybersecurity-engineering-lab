"""Keep independently selected source constraints when exporting or replaying host CSV."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

from asset_review import _canonical, _digest, _publish, _read
from asset_review_csv import MAX_CSV_BYTES, _render_csv
from source_review import MAX_REQUIREMENTS_BYTES, _pin, review_constrained


def export_table(originals, requirements, **settings):
    constrained = review_constrained(originals, requirements, **settings)
    data, summary = _render_csv(constrained['review'], context=dict(
        requirements_sha256=constrained['requirements_sha256'],
        constrained_review_sha256=_digest(constrained), source_authenticity_verified='false'))
    return data, dict(summary, status='source_constrained_identity_csv_created',
        requirements_sha256=constrained['requirements_sha256'],
        constrained_review_sha256=_digest(constrained), source_authenticity_verified=False)


def verify_table(originals, requirements, received, *, expected_csv_sha256, **settings):
    if type(received) is not bytes or len(received) > MAX_CSV_BYTES:
        raise ValueError('bounded received CSV required')
    _pin(received, expected_csv_sha256)
    reproduced, summary = export_table(originals, requirements, **settings)
    if received != reproduced:
        raise ValueError('complete constrained CSV did not reproduce')
    return dict(summary, status='source_constrained_identity_csv_reproduced')


def exercise():
    root = Path(__file__).resolve().parent/'examples'
    originals = [(root/name).read_bytes() for name in ('cloud.json', 'endpoint.json')]
    requirements = (root/'source-requirements.json').read_bytes()
    settings = dict(expected_requirements_sha256=hashlib.sha256(requirements).hexdigest(),
                    scope='synthetic', namespace='synthetic-assets')
    data, summary = export_table(originals, requirements, **settings)
    with tempfile.TemporaryDirectory(prefix='constrained-asset-table-') as temporary:
        path = Path(temporary)/'review.csv'; _publish(path, data)
        verify_table(originals, requirements, path.read_bytes(),
            expected_csv_sha256=hashlib.sha256(data).hexdigest(), **settings)
    reduced = b'\n'.join(data.splitlines()[:-1])+b'\n'
    try:
        verify_table(originals, requirements, reduced,
            expected_csv_sha256=hashlib.sha256(reduced).hexdigest(), **settings)
    except ValueError:
        pass
    else:
        raise ValueError('repinned filtered table accepted')
    return dict(summary, status='source_constrained_identity_csv_exercise_passed',
                repinned_filtered_table_rejected=True, artifacts_retained=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for name in ('create', 'verify'):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument('sources', type=Path, nargs='+')
        sub.add_argument('--requirements', type=Path, required=True)
        sub.add_argument('--expected-requirements-sha256', required=True)
        sub.add_argument('--scope', choices=('synthetic','owned','authorized'), required=True)
        sub.add_argument('--namespace', required=True)
        if name == 'create': sub.add_argument('--output', type=Path, required=True)
        else:
            sub.add_argument('--csv', type=Path, required=True)
            sub.add_argument('--expected-csv-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo': result = exercise()
        else:
            if not 2 <= len(args.sources) <= 8: raise ValueError('two to eight sources required')
            settings = dict(expected_requirements_sha256=args.expected_requirements_sha256,
                            scope=args.scope, namespace=args.namespace)
            originals = [_read(path) for path in args.sources]
            requirements = _read(args.requirements, MAX_REQUIREMENTS_BYTES)
            if args.command == 'create':
                data, result = export_table(originals, requirements, **settings)
                _publish(args.output, data)
            else:
                result = verify_table(originals, requirements, _read(args.csv, MAX_CSV_BYTES),
                    expected_csv_sha256=args.expected_csv_sha256, **settings)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError):
        print('error: constrained asset table unavailable; check private originals, requirements, pins and output',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__ == '__main__': raise SystemExit(main())
