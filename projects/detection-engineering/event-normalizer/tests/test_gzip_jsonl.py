"""Saved gzip JSON Lines use the same records, bounds and publication rules."""

from contextlib import redirect_stdout, redirect_stderr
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
import zlib

SRC = Path(__file__).resolve().parents[1]/'src'
sys.path.insert(0, str(SRC))
from event_normalizer import cli, correlation_cli, evidence_verify, jsonl_source

FIXTURES = Path(__file__).parent/'fixtures'
EVENT = b'{"timestamp":"2026-12-12T12:00:00Z","event_type":"flow"}\n'


class GzipJsonlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root/'saved-data'
        self.output = self.root/'normalized.jsonl'

    def invoke(self, main, args):
        out, error = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(error): status = main(args)
        self.assertNotIn('Traceback', error.getvalue())
        return status, out.getvalue(), error.getvalue()

    def test_plain_and_gzip_match_for_normalization_attack_mappings_and_correlation(self):
        for fixture in ('mixed_events.jsonl', 'repeated_attempts.jsonl'):
            original = (FIXTURES/fixture).read_bytes()
            for main, flags in ((cli.main, []), (cli.main, ['--attack-mappings']),
                    (correlation_cli.main, []), (correlation_cli.main, ['--include-evidence'])):
                with self.subTest(fixture=fixture, flags=flags, command=main.__module__):
                    self.source.write_bytes(original)
                    plain = self.invoke(main, [str(self.source), *flags])
                    self.source.write_bytes(gzip.compress(original, mtime=0))
                    zipped = self.invoke(main, [str(self.source), *flags])
                    self.assertEqual(plain[0], 0)
                    self.assertEqual(zipped, plain)

    def test_report_created_from_compressed_input_reproduces_from_either_representation(self):
        original = (FIXTURES/'repeated_attempts.jsonl').read_bytes()
        self.source.write_bytes(gzip.compress(original, mtime=0))
        status, text, _ = self.invoke(correlation_cli.main, [str(self.source), '--include-evidence'])
        self.assertEqual(status, 0)
        report = self.root/'report.json'; report.write_text(text)
        for data in (original, gzip.compress(original, mtime=1)):
            self.source.write_bytes(data)
            status, text, _ = self.invoke(evidence_verify.main, [str(self.source), str(report)])
            self.assertEqual(status, 0)
            result = json.loads(text)
            self.assertEqual((result['events_read'], result['finding_count'], result['evidence_references']), (4,1,4))

    def test_magic_not_filename_selects_compression(self):
        self.source = self.root/'plain.jsonl.gz'
        self.source.write_bytes(EVENT)
        self.assertEqual(self.invoke(cli.main, [str(self.source)])[0], 0)
        self.source = self.root/'gzip-without-extension'
        self.source.write_bytes(gzip.compress(EVENT, mtime=0))
        self.assertEqual(self.invoke(cli.main, [str(self.source)])[0], 0)

    def test_gzip_members_share_decompressed_line_numbers_and_blank_lines(self):
        lines = (FIXTURES/'repeated_attempts.jsonl').read_bytes().splitlines(keepends=True)
        self.source.write_bytes(gzip.compress(b'\n'+lines[0], mtime=0)+
            gzip.compress(b'\n'+b''.join(lines[1:]), mtime=0))
        status, text, _ = self.invoke(correlation_cli.main, [str(self.source), '--include-evidence'])
        self.assertEqual(status, 0)
        refs = json.loads(text)['findings'][0]['evidence']
        self.assertEqual([r['line_number'] for r in refs], [2,4,5,6])

    def test_complete_and_empty_gzip_publish_private_uncompressed_output(self):
        for original in (EVENT, b''):
            self.source.write_bytes(gzip.compress(original, mtime=0))
            self.assertEqual(self.invoke(cli.main, [str(self.source), '--output', str(self.output)])[0], 0)
            self.assertEqual(len(self.output.read_text().splitlines()), int(bool(original)))
            if os.name=='posix': self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

    def test_damaged_gzip_never_publishes_or_returns_a_batch_report(self):
        good = gzip.compress(EVENT*200, mtime=0)
        crc = bytearray(good); crc[-8] ^= 1
        invalid_deflate = b'\x1f\x8b\x08\x00'+b'\x00'*6+b'\x07'+b'\x00'*8
        for data in (good[:-1], good[:5], bytes(crc), invalid_deflate, good+b'not-gzip'):
            with self.subTest(kind=len(data)):
                self.source.write_bytes(data)
                self.output.write_bytes(b'prior complete output')
                status, out, error = self.invoke(cli.main, [str(self.source), '--output', str(self.output)])
                self.assertEqual(status, 2); self.assertEqual(out, '')
                self.assertIn('invalid or incomplete gzip', error)
                self.assertEqual(self.output.read_bytes(), b'prior complete output')
                self.assertEqual(list(self.root.glob('.normalize-*')), [])
                self.output.unlink()
                self.assertEqual(self.invoke(cli.main, [str(self.source), '--output', str(self.output)])[0], 2)
                self.assertFalse(self.output.exists())
                status, out, _ = self.invoke(correlation_cli.main, [str(self.source)])
                self.assertEqual((status, out), (2,''))

    def test_invalid_decoded_tail_never_replaces_prior_output(self):
        for tail in (b'{bad\n', b'\xff\n', b' '*(cli.MAX_LINE_CHARS+1)):
            self.source.write_bytes(gzip.compress(EVENT+tail, mtime=0))
            self.output.write_bytes(b'keep')
            self.assertEqual(self.invoke(cli.main, [str(self.source), '--output', str(self.output)])[0], 2)
            self.assertEqual(self.output.read_bytes(), b'keep')
            status, out, _ = self.invoke(correlation_cli.main, [str(self.source)])
            self.assertEqual((status, out), (2,''))

    def test_expanded_event_count_is_bounded_in_correlation(self):
        self.source.write_bytes(gzip.compress(EVENT*(correlation_cli.MAX_EVENTS+1), mtime=0))
        status, out, error = self.invoke(correlation_cli.main, [str(self.source)])
        self.assertEqual((status, out), (2,''))
        self.assertIn('batch exceeds', error)

    def test_corrupt_source_cannot_verify_an_otherwise_valid_empty_report(self):
        report = self.root/'empty.json'; report.write_text(json.dumps(correlation_cli.correlate_jsonl(StringIO(''), include_evidence=True)))
        self.source.write_bytes(gzip.compress(b'', mtime=0)[:-1])
        status, out, _ = self.invoke(evidence_verify.main, [str(self.source), str(report)])
        self.assertEqual((status, out), (2,''))

    def test_gzip_input_alias_still_rejects_without_replacing_source(self):
        data = gzip.compress(EVENT, mtime=0); self.source.write_bytes(data)
        os.link(self.source, self.output)
        self.assertEqual(self.invoke(cli.main, [str(self.source), '--output', str(self.output)])[0], 2)
        self.assertEqual(self.source.read_bytes(), data)

    def test_decode_context_closes_owned_streams_after_error(self):
        self.source.write_bytes(gzip.compress(EVENT, mtime=0))
        captured = None
        with self.assertRaises(RuntimeError):
            with jsonl_source.open_jsonl(self.source) as source:
                captured = source
                raise RuntimeError('synthetic consumer failure')
        self.assertTrue(captured.closed)
        for error in (EOFError(), zlib.error()):
            with patch.object(jsonl_source.gzip, 'GzipFile', side_effect=error):
                with self.assertRaisesRegex(ValueError, 'invalid or incomplete gzip'):
                    with jsonl_source.open_jsonl(self.source): pass

    def test_real_module_accepts_gzip_and_preserves_output_on_crc_failure(self):
        data = gzip.compress(EVENT, mtime=0); self.source.write_bytes(data)
        command = [sys.executable, '-m', 'event_normalizer', str(self.source), '--output', str(self.output)]
        env = os.environ | {'PYTHONPATH':str(SRC)}
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        before = self.output.read_bytes()
        corrupt = bytearray(data); corrupt[-8] ^= 1; self.source.write_bytes(corrupt)
        result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn('Traceback', result.stderr)
        self.assertEqual(self.output.read_bytes(), before)


if __name__=='__main__': unittest.main()
