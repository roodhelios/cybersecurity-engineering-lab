"""Disclose exact original evidence only after complete current-model replay."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
from event_normalizer import zeek_review as review

FIXTURE = Path(__file__).parent/'fixtures/repeated_attempts.log'


def pin(raw): return hashlib.sha256(raw).hexdigest()


class ZeekTraceTests(unittest.TestCase):
    def setUp(self):
        self.raw = FIXTURE.read_bytes()
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def report(self, raw):
        return json.dumps(review.build_review(raw, scope='synthetic')).encode()

    def trace(self, raw, report, line=8, **settings):
        return review.trace_review_line(raw, report, original_line=line,
            scope=settings.get('scope', 'synthetic'),
            expected_input_sha256=settings.get('input_pin', pin(raw)),
            expected_report_sha256=settings.get('report_pin', pin(report)))

    def test_plain_gzip_and_crlf_trace_original_not_converted_positions(self):
        for ending in (b'\n', b'\r\n'):
            expanded = self.raw.replace(b'\n', ending)
            for compressed in (False, True):
                raw = gzip.compress(expanded, mtime=0) if compressed else expanded
                report = self.report(raw)
                for number in range(8, 12):
                    with self.subTest(ending=ending, compressed=compressed, number=number):
                        row, receipt = self.trace(raw, report, number)
                        self.assertEqual(row, expanded.split(b'\n')[number-1]+b'\n')
                        self.assertEqual(receipt, dict(status='zeek_finding_line_traced',
                            line_number=number, line_sha256=pin(row), input_sha256=pin(raw),
                            report_sha256=pin(report)))

    def test_uncited_headers_trailer_and_invalid_indices_reject(self):
        report = self.report(self.raw)
        for number in (1, 4, 7, 12, 99999, 0, -1, True, 8.0, '8'):
            with self.subTest(number=number), self.assertRaises(ValueError):
                self.trace(self.raw, report, number)
        header = b'\n'.join(self.raw.splitlines()[:7])+b'\n'
        with self.assertRaises(ValueError): self.trace(header, self.report(header), 1)

    def test_both_independent_pins_are_checked_before_import(self):
        report = self.report(self.raw)
        with patch.object(review, 'build_review', side_effect=AssertionError('must not import')):
            for settings in ({'input_pin':'0'*64}, {'input_pin':'invalid'},
                             {'report_pin':'0'*64}, {'report_pin':'invalid'}):
                with self.subTest(settings=settings), self.assertRaises(ValueError):
                    self.trace(self.raw, report, **settings)

    def test_repinned_edited_evidence_and_repacked_original_cannot_disclose(self):
        raw = gzip.compress(self.raw, mtime=0); report = self.report(raw)
        for change in ('removed', 'redirected', 'unrelated-count'):
            value = json.loads(report)
            if change == 'removed': value['correlation']['findings'][0]['evidence'].pop()
            elif change == 'redirected': value['correlation']['findings'][0]['evidence'][0]['original_line_number'] = 1
            else: value['correlation']['events_read'] += 1
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.trace(raw, json.dumps(value).encode())
        with self.assertRaises(ValueError): self.trace(gzip.compress(self.raw, mtime=1), report)
        with self.assertRaises(ValueError): self.trace(raw, report, scope='owned')
        with self.assertRaises((ValueError, EOFError, OSError)): self.trace(raw[:-1], report)
        with self.assertRaises(ValueError): self.trace(self.raw+b'invalid-tail\n', report)
        with patch.object(review, 'MAX_INPUT_BYTES', 1), self.assertRaises(ValueError):
            self.trace(raw, report)

    def test_cli_private_exclusive_publication_and_fixed_failure_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); source = root/'conn.gz'; retained = root/'review.json'; output = root/'line.tsv'
            raw = gzip.compress(self.raw, mtime=0); report = self.report(raw)
            source.write_bytes(raw); retained.write_bytes(report)
            command = ['trace', str(source), str(retained), '--scope', 'synthetic',
                '--expected-input-sha256', pin(raw), '--expected-report-sha256', pin(report),
                '--line', '8', '--output', str(output)]
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(review.main(command), 0)
            self.assertEqual(err.getvalue(), '')
            self.assertEqual(output.read_bytes(), self.raw.split(b'\n')[7]+b'\n')
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(out.getvalue())['line_sha256'], pin(output.read_bytes()))
            for private in ('192.0.2.', str(root), 'conn.gz'): self.assertNotIn(private, out.getvalue())
            for failure in ('exists', 'symlink', 'repinned-edited'):
                if failure == 'symlink':
                    output.unlink(); output.symlink_to(source)
                if failure == 'repinned-edited':
                    output.unlink(); value = json.loads(report); value['correlation']['findings'] = []
                    changed = json.dumps(value).encode(); retained.write_bytes(changed)
                    command[command.index('--expected-report-sha256')+1] = pin(changed)
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(review.main(command), 2)
                self.assertEqual(out.getvalue(), ''); self.assertNotIn(str(root), err.getvalue())
                self.assertEqual(source.read_bytes(), raw)
                if failure == 'repinned-edited': self.assertFalse(output.exists())


if __name__ == '__main__': unittest.main()
