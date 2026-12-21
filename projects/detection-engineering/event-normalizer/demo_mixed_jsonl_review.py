"""Hand off one synthetic gzip JSONL file containing Zeek and Suricata records."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'src'))
from event_normalizer.jsonl_review import main as review_main


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exercise():
    fixtures = ROOT / 'tests/fixtures'
    zeek = (fixtures / 'repeated_attempts.jsonl').read_bytes().splitlines()
    alert = (fixtures / 'mixed_events.jsonl').read_bytes().splitlines()[0]
    mixed = b'\n'.join([zeek[0], alert, b'', *zeek[1:]]) + b'\n'
    with TemporaryDirectory(prefix='mixed-jsonl-review-') as directory:
        root = Path(directory)
        original, repacked, report = (root / name for name in
                                    ('capture.jsonl.gz', 'repacked.jsonl.gz', 'review.json'))
        original.write_bytes(gzip.compress(mixed, mtime=0))
        repacked.write_bytes(gzip.compress(mixed, mtime=1))
        input_pin = digest(original)
        settings = ['--scope', 'synthetic', '--expected-input-sha256', input_pin]
        with redirect_stdout(StringIO()) as created, redirect_stderr(StringIO()):
            if review_main(['create', str(original), *settings, '--output', str(report)]) != 0:
                raise ValueError('review creation failed')
        report_pin = json.loads(created.getvalue())['report_sha256']
        saved = report.read_bytes()
        retained = json.loads(saved)['correlation']
        lines = [row['line_number'] for finding in retained['findings'] for row in finding['evidence']]
        if (retained['events_read'], retained['finding_count'], lines) != (5, 1, [1, 4, 5, 6]):
            raise ValueError('mixed input did not reproduce the expected Zeek lineage')
        verify = [str(report), *settings, '--expected-report-sha256', report_pin, '--source-counts']
        with redirect_stdout(StringIO()) as reproduced, redirect_stderr(StringIO()):
            if review_main(['verify', str(original), *verify]) != 0:
                raise ValueError('original handoff did not reproduce')
        recipient = json.loads(reproduced.getvalue())
        if recipient['events_by_source'] != {'suricata': 1, 'zeek': 4}:
            raise ValueError('mixed input did not reproduce the expected sensor counts')
        selected = root / 'line.jsonl'
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            if review_main(['trace', str(original), str(report), *settings,
                            '--expected-report-sha256', report_pin, '--line', '4', '--output', str(selected)]) != 0:
                raise ValueError('finding record did not trace')
        if selected.read_bytes() != zeek[1] + b'\n':
            raise ValueError('selected raw record differs')
        with redirect_stdout(StringIO()) as rejected, redirect_stderr(StringIO()):
            if review_main(['verify', str(repacked), *verify]) != 2 or rejected.getvalue():
                raise ValueError('repacked gzip was not rejected cleanly')
        if digest(original) != input_pin or report.read_bytes() != saved:
            raise ValueError('handoff changed original or report')
        return {'status': 'mixed_jsonl_review_exercise_passed',
                'events_read': retained['events_read'], 'finding_count': retained['finding_count'],
                'zeek_evidence_lines': lines, 'suricata_alert_line': 2,
                'recipient_status': recipient['status'], 'events_by_source': recipient['events_by_source'],
                'repacked_gzip': 'rejected', 'traced_finding_line': 4}


if __name__ == '__main__':
    try:
        print(json.dumps(exercise(), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError):
        print('error: mixed original JSONL review exercise failed', file=sys.stderr)
        raise SystemExit(2)
