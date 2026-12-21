"""Replay exact plain and gzip inputs without changing correlation semantics."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from event_normalizer import jsonl_review as review
from event_normalizer.correlation_cli import correlate_jsonl

FIXTURE = Path(__file__).parent / 'fixtures/repeated_attempts.jsonl'


class JsonlReviewTests(unittest.TestCase):
    def build(self, data):
        return review.build_review(data, expected_input_sha256=review._sha(data), scope='synthetic')

    def verify(self, data, report):
        raw = json.dumps(report).encode('utf-8')
        return review.verify_review(data, raw, expected_input_sha256=review._sha(data),
            expected_report_sha256=review._sha(raw), scope='synthetic')

    def test_gzip_repack_keeps_findings_but_breaks_original_replay(self):
        plain = FIXTURE.read_bytes()
        a = gzip.compress(plain, mtime=1)
        b = gzip.compress(plain, mtime=2)
        report = self.build(a)
        expected = correlate_jsonl(StringIO(plain.decode()), include_evidence=True)
        self.assertEqual(report['correlation'], expected)
        self.assertEqual(self.build(b)['correlation'], expected)
        self.assertEqual(self.verify(a, report), report)
        with self.assertRaises(ValueError):
            self.verify(b, report)

    def test_original_lines_survive_crlf_and_blank_lines(self):
        data = b'\r\n' + FIXTURE.read_bytes().replace(b'\n', b'\r\n')
        report = self.build(data)
        finding = report['correlation']['findings'][0]
        self.assertEqual([item['line_number'] for item in finding['evidence']], [2, 3, 4, 5])

    def test_pins_checked_before_correlation(self):
        with patch.object(review, 'correlate_jsonl', side_effect=AssertionError('must not parse')):
            with self.assertRaises(ValueError):
                review.build_review(b'a', expected_input_sha256='0'*64, scope='synthetic')
            with self.assertRaises(ValueError):
                review.verify_review(b'a', b'{}', expected_input_sha256=review._sha(b'a'),
                    expected_report_sha256='0'*64, scope='synthetic')

    def test_repinning_changed_report_cannot_pass_replay(self):
        data = FIXTURE.read_bytes()
        report = self.build(data)
        report['correlation']['findings'][0]['evidence'][0]['line_number'] += 1
        with self.assertRaises(ValueError):
            self.verify(data, report)

    def test_expanded_budget_and_truncated_gzip_reject(self):
        with patch.object(review, 'DEFAULT_INPUT_BYTES', 100):
            with self.assertRaises(ValueError):
                self.build(gzip.compress(b' '*101))
        with self.assertRaises(EOFError):
            self.build(gzip.compress(FIXTURE.read_bytes())[:-1])

    def test_cli_replay_private_output_and_no_replacement(self):
        with TemporaryDirectory() as directory:
            output = Path(directory) / 'report.json'
            settings = [str(FIXTURE), '--expected-input-sha256', review._sha(FIXTURE.read_bytes()),
                '--scope', 'synthetic']
            args = ['create', *settings, '--output', str(output)]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(review.main(args), 0)
                saved = output.read_bytes()
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                self.assertEqual(review.main(args), 2)
                self.assertEqual(review.main(['verify', *settings, str(output),
                    '--expected-report-sha256', review._sha(saved)]), 0)
            self.assertEqual(output.read_bytes(), saved)

    def test_source_counts_replay_mixed_input_without_changing_saved_report(self):
        alert = (FIXTURE.parent / 'mixed_events.jsonl').read_bytes().splitlines()[0]
        mixed = gzip.compress(alert + b'\n\n' + FIXTURE.read_bytes(), mtime=0)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source, default, counted = (root / name for name in ('mixed.gz', 'default.json', 'counted.json'))
            source.write_bytes(mixed)
            settings = [str(source), '--scope', 'synthetic', '--expected-input-sha256', review._sha(mixed)]
            for output, extra in ((default, []), (counted, ['--source-counts'])):
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                    self.assertEqual(review.main(['create', *settings, *extra, '--output', str(output)]), 0)
                summary = json.loads(out.getvalue())
                if extra:
                    self.assertEqual(summary['events_by_source'], {'suricata': 1, 'zeek': 4})
                    self.assertEqual((summary['events_read'], summary['finding_count']), (5, 1))
                    self.assertNotIn(str(root), out.getvalue())
                else:
                    self.assertNotIn('events_by_source', summary)
            saved = default.read_bytes()
            self.assertEqual(counted.read_bytes(), saved)
            verify = ['verify', *settings, str(counted), '--expected-report-sha256', review._sha(saved),
                      '--source-counts']
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(review.main(verify), 0)
            self.assertEqual(json.loads(out.getvalue())['events_by_source'], {'suricata': 1, 'zeek': 4})
            source.write_bytes(gzip.compress(alert + b'\n\n' + FIXTURE.read_bytes(), mtime=1))
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(review.main(verify), 2)
            self.assertEqual(out.getvalue(), '')

    def test_trace_mixed_gzip_keeps_exact_crlf_and_only_replayed_finding_lines(self):
        alert = (FIXTURE.parent / 'mixed_events.jsonl').read_bytes().splitlines()[0]
        rows = FIXTURE.read_bytes().splitlines()
        mixed = b'\r\n'.join([alert, b'', *rows]) + b'\r\n'
        data = gzip.compress(mixed, mtime=0)
        report = self.build(data)
        raw = (review._canonical(report) + '\n').encode()
        pins = dict(expected_input_sha256=review._sha(data), expected_report_sha256=review._sha(raw),
                    scope='synthetic')
        line, summary = review.trace_review_line(data, raw, original_line=4, **pins)
        self.assertEqual(line, rows[1] + b'\r\n')
        self.assertEqual(summary['line_sha256'], review._sha(line))
        for invalid in (0, 1, 2):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                review.trace_review_line(data, raw, original_line=invalid, **pins)
        report['correlation']['findings'][0]['evidence'][0]['line_number'] = 1
        edited = review._canonical(report).encode()
        with self.assertRaisesRegex(ValueError, 'does not reproduce'):
            review.trace_review_line(data, edited, original_line=1,
                                     **(pins | {'expected_report_sha256': review._sha(edited)}))

    def test_trace_cli_private_file_with_redacted_stdout_and_no_overwrite(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            report, output = root/'review.json', root/'line.jsonl'
            original = FIXTURE.read_bytes()
            raw = review._canonical(self.build(original)).encode()
            report.write_bytes(raw)
            args = ['trace', str(FIXTURE), str(report), '--line', '1', '--output', str(output),
                    '--scope', 'synthetic', '--expected-input-sha256', review._sha(original),
                    '--expected-report-sha256', review._sha(raw)]
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(review.main(args), 0)
            line = output.read_bytes()
            self.assertEqual(line, original.splitlines(keepends=True)[0])
            self.assertEqual(json.loads(out.getvalue())['line_sha256'], review._sha(line))
            self.assertNotIn(line.decode().strip(), out.getvalue())
            self.assertNotIn(directory, out.getvalue())
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(review.main(args), 2)
            self.assertEqual(output.read_bytes(), line)
