"""Normalize, correlate and reproduce synthetic gzip JSONL through local commands."""

from contextlib import redirect_stdout, redirect_stderr
import gzip
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'src'))
from event_normalizer import cli, correlation_cli, evidence_verify


def capture(command, args, expected=0):
    out, error = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(error): status = command(args)
    if status != expected or (expected and out.getvalue()):
        raise ValueError('unexpected command result')
    return out.getvalue()


def exercise():
    with tempfile.TemporaryDirectory(prefix='gzip-events-') as temporary:
        root = Path(temporary)
        original = (ROOT/'tests/fixtures/repeated_attempts.jsonl').read_bytes()
        data = gzip.compress(original, mtime=0)
        source = root/'events.jsonl.gz'; source.write_bytes(data)
        normalized, report = root/'normalized.jsonl', root/'correlation.json'
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            capture(cli.main, [str(source), '--output', str(normalized)])
            capture(correlation_cli.main, [str(source), '--include-evidence', '--output', str(report)])
            reproduced = json.loads(capture(evidence_verify.main, [str(source), str(report)]))
            before = normalized.read_bytes()
            report_before = report.read_bytes()
            damaged = bytearray(data); damaged[-8] ^= 1; source.write_bytes(damaged)
            for command, args in ((cli.main, [str(source), '--output', str(normalized)]),
                    (correlation_cli.main, [str(source), '--include-evidence', '--output', str(report)]),
                    (evidence_verify.main, [str(source), str(report)])):
                capture(command, args, expected=2)
            if normalized.read_bytes()!=before:
                raise ValueError('damaged source replaced complete output')
            if report.read_bytes()!=report_before:
                raise ValueError('damaged source replaced complete correlation report')
    return dict(status='gzip_jsonl_exercise_passed', events_read=reproduced['events_read'],
        finding_count=reproduced['finding_count'], evidence_references=reproduced['evidence_references'],
        corrupt_commands_rejected=3, prior_output_preserved=True, prior_correlation_preserved=True,
        interpretation='Synthetic saved records only. No sensor, packets or confirmed compromise.')


def main():
    try: result = exercise()
    except (OSError, ValueError, TypeError, KeyError):
        print('error: gzip JSONL exercise failed', file=sys.stderr); return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__=='__main__': raise SystemExit(main())
