"""Retain a complete correlation report without shell truncation or input replacement."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'src'))
from event_normalizer import cli, correlation_cli, evidence_verify

FIXTURE = ROOT/'tests/fixtures/repeated_attempts.jsonl'


class CorrelationOutputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root/'input.jsonl'
        self.source.write_bytes(FIXTURE.read_bytes())
        self.output = self.root/'review.json'

    def run_command(self, *extra):
        stdout, stderr = StringIO(), StringIO()
        with patch('socket.socket', side_effect=AssertionError('network forbidden')), \
                redirect_stdout(stdout), redirect_stderr(stderr):
            status = correlation_cli.main([str(self.source), '--include-evidence',
                '--output', str(self.output), *extra])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_native_module_private_file_matches_stdout_and_reproduces(self):
        result = subprocess.run([sys.executable, '-m', 'event_normalizer.correlation_cli',
            str(self.source), '--include-evidence', '--output', str(self.output)],
            cwd=ROOT, env=dict(os.environ, PYTHONPATH=str(ROOT/'src')),
            text=True, capture_output=True, timeout=10)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, '', ''))
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(correlation_cli.main([str(self.source), '--include-evidence']), 0)
        self.assertEqual(self.output.read_text(), out.getvalue())
        with redirect_stdout(StringIO()):
            self.assertEqual(evidence_verify.main([str(self.source), str(self.output)]), 0)
        if os.name == 'posix': self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

    def test_malformed_tail_preserves_prior_and_does_not_create_new_report(self):
        self.assertEqual(self.run_command()[0], 0)
        before = self.output.read_bytes()
        self.source.write_bytes(FIXTURE.read_bytes()+b'not-json\n')
        self.assertEqual(self.run_command()[:2], (2, ''))
        self.assertEqual(self.output.read_bytes(), before)
        self.output.unlink()
        self.assertEqual(self.run_command()[:2], (2, ''))
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob('.normalize-*')))

    def test_gzip_checksum_and_expanded_budget_fail_without_replacing_report(self):
        self.assertEqual(self.run_command()[0], 0)
        before = self.output.read_bytes()
        compressed = gzip.compress(FIXTURE.read_bytes(), mtime=0)
        self.source.write_bytes(compressed)
        self.assertEqual(self.run_command()[:2], (0, ''))
        self.assertEqual(self.output.read_bytes(), before)
        self.assertEqual(self.run_command('--max-input-bytes', '20')[:2], (2, ''))
        damaged = bytearray(compressed); damaged[-8] ^= 1; self.source.write_bytes(damaged)
        self.assertEqual(self.run_command()[:2], (2, ''))
        self.assertEqual(self.output.read_bytes(), before)

    def test_input_aliases_symlinks_and_special_outputs_are_not_replaced(self):
        before = self.source.read_bytes()
        self.output = self.source
        self.assertEqual(self.run_command()[:2], (2, ''))
        self.assertEqual(self.source.read_bytes(), before)
        self.output = self.root/'hardlink'; os.link(self.source, self.output)
        self.assertEqual(self.run_command()[:2], (2, ''))
        self.assertEqual(self.source.read_bytes(), before)
        self.output = self.root/'symlink'; self.output.symlink_to(self.source)
        self.assertEqual(self.run_command()[:2], (2, ''))
        self.assertTrue(self.output.is_symlink())
        self.output = self.root/'directory'; self.output.mkdir()
        self.assertEqual(self.run_command()[:2], (2, ''))
        self.assertTrue(self.output.is_dir())
        self.assertEqual(self.source.read_bytes(), before)

    def test_fsync_and_replace_failures_preserve_prior_and_clean_temporary(self):
        self.output.write_bytes(b'previous complete review')
        for operation in ('fsync', 'replace'):
            with self.subTest(operation=operation), patch.object(cli.os, operation, side_effect=OSError('synthetic I/O failure')):
                self.assertEqual(self.run_command()[:2], (2, ''))
            self.assertEqual(self.output.read_bytes(), b'previous complete review')
            self.assertFalse(list(self.root.glob('.normalize-*')))

    def test_empty_input_replaces_old_report_with_complete_zero_result(self):
        self.output.write_bytes(b'previous complete review'); self.source.write_bytes(b'\n')
        self.assertEqual(self.run_command()[:2], (0, ''))
        result = json.loads(self.output.read_bytes())
        self.assertEqual((result['events_read'], result['finding_count'], result['findings']), (0, 0, []))

    def test_stdin_and_version_one_remain_supported(self):
        output = StringIO()
        with patch('sys.stdin', StringIO(FIXTURE.read_text())), redirect_stdout(output):
            self.assertEqual(correlation_cli.main(['--output', str(self.output)]), 0)
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(json.loads(self.output.read_bytes())['schema_version'], 1)


if __name__ == '__main__':
    unittest.main()
