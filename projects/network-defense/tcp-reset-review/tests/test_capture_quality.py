"""Saved quality claims never suppress findings or establish complete capture."""

import copy
from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import capture_quality as quality
import tcp_reset_review as reset


class CaptureQualityTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT/'examples/connections.jsonl').read_bytes()
        self.loss = (ROOT/'examples/capture-loss.jsonl').read_bytes()
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def options(self, loss=None):
        return dict(scope='synthetic', peer='fixture-worker', min_resets=3, window_seconds=60,
            expected_source_sha256=quality._digest(self.source),
            expected_loss_sha256=quality._digest(self.loss if loss is None else loss))

    def review(self, loss=None, **changes):
        loss = self.loss if loss is None else loss
        options = self.options(loss); options.update(changes)
        return quality.review_quality(self.source, loss, **options)

    def test_preserves_complete_reset_report_and_missing_no_ack_states(self):
        result = self.review()
        self.assertEqual(result['reset_review'], reset.review_bytes(self.source, scope='synthetic'))
        self.assertEqual(result['finding_connection_signal_counts'],
            dict(gap_or_loss_reported=1, no_ack_signal=1, no_measurement_supplied=1))
        self.assertEqual([r['measurement_line'] for r in result['finding_quality'][0]['evidence']], [1, 2, None])
        self.assertEqual(result['other_peer_record_count'], 1)
        self.assertEqual(result['findings_suppressed'], 0)
        for field in ('sensor_association_verified', 'collection_completeness_verified', 'reset_cause_verified'):
            self.assertIs(result[field], False)

    def test_zero_loss_is_only_a_claim_and_zero_ack_positive_claim_is_preserved(self):
        rows = [json.loads(line) for line in self.loss.splitlines()]
        rows[0].update(gaps=0, percent_lost=0)
        rows[1].update(gaps=1, percent_lost=2)
        result = self.review(b'\n'.join(json.dumps(row).encode() for row in rows))
        self.assertEqual(result['finding_connection_signal_counts']['no_gap_or_loss_reported'], 1)
        self.assertEqual(result['measurements'][1]['signal'], 'no_ack_signal')
        self.assertTrue(result['measurements'][1]['gap_or_loss_claim'])
        self.assertEqual(len(result['reset_review']['findings']), 1)

    def test_empty_file_and_absent_selected_peer_keep_all_connections_missing(self):
        for data in (b'', self.loss.splitlines()[2]):
            result = self.review(data)
            self.assertEqual(result['finding_connection_signal_counts'], {'no_measurement_supplied':3})
            self.assertEqual(result['selected_peer_measurement_count'], 0)

    def test_interval_is_open_left_closed_right_with_submicrosecond_precision(self):
        base = b'{"ts":1793235600.000000000000000001,"ts_delta":0.000000000000000001,"peer":"fixture-worker","gaps":0,"acks":5,"percent_lost":0.412308930008045}'
        self.assertEqual(self.review(base)['finding_connection_signal_counts'], {'no_measurement_supplied':3})
        ending = base.replace(b'1793235600.000000000000000001', b'1793235600')
        result = self.review(ending)
        self.assertEqual(result['finding_quality'][0]['evidence'][0]['measurement_line'], 1)
        self.assertEqual(result['measurements'][0]['percent_lost'], '0.412308930008045')
        self.assertEqual(result['measurements'][0]['start_epoch'], '1793235599.999999999999999999')
        self.assertEqual(quality._number(quality._units(Decimal('900.0000550746918'), 86400)), '900.0000550746918')

    def test_adjacent_intervals_allowed_overlap_and_duplicates_reject(self):
        first = self.loss.splitlines()[0]
        self.assertEqual(self.review()['selected_peer_measurement_count'], 2)
        for data in (first+b'\n'+first, self.loss.replace(b'1793235645', b'1793235644')):
            with self.assertRaises(ValueError): self.review(data)

    def test_schema_numeric_bounds_and_all_rows_are_validated(self):
        original = json.loads(self.loss.splitlines()[0])
        for changes in ({'ts': True}, {'ts':'2026-11-30T00:00:00Z'}, {'ts': -1},
                        {'ts_delta':0}, {'ts_delta':86401}, {'gaps':True}, {'acks':-1},
                        {'percent_lost':101}, {'percent_lost':'2'}, {'peer':'../unsafe'},
                        {'acks':2**64}):
            row = copy.deepcopy(original); row.update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.review(self.loss + json.dumps(row).encode())
        for data in (b'\n', b'[]', b'{"ts":1,"ts":2}', self.loss.replace(b'"percent_lost":2', b'"percent_lost":NaN'),
                     self.loss.replace(b'"ts_delta":30', b'"ts_delta":0.0000000000000000001')):
            with self.subTest(data=data[:30]), self.assertRaises(ValueError): self.review(data)

    def test_all_pins_precede_parsing_and_review_parameters_are_independent(self):
        with patch.object(reset, 'review_bytes', side_effect=AssertionError('must not parse')):
            for name in ('expected_source_sha256', 'expected_loss_sha256'):
                with self.assertRaises(ValueError): self.review(**{name:'0'*64})
        for changes in ({'scope':'unknown'}, {'min_resets':True}, {'window_seconds':0}, {'peer':'bad peer'}):
            with self.assertRaises(ValueError): self.review(**changes)

    def test_line_digest_and_input_pins_preserve_original_lf_and_crlf_bytes(self):
        result = self.review()
        self.assertEqual(result['measurements'][0]['line_sha256'], quality._digest(self.loss.splitlines()[0]))
        crlf = self.loss.replace(b'\n', b'\r\n')
        changed = self.review(crlf)
        self.assertEqual(result['measurements'], changed['measurements'])
        self.assertNotEqual(result['loss_sha256'], changed['loss_sha256'])

    def test_complete_replay_rejects_repinned_forgery_and_changed_peer(self):
        result = self.review(); data = quality._canonical(result)
        self.assertEqual(quality.verify_quality(self.source, self.loss, data,
            expected_report_sha256=quality._digest(data), **self.options())['finding_count'], 1)
        result['reset_review']['findings'] = []
        forged = quality._canonical(result)
        with self.assertRaises(ValueError):
            quality.verify_quality(self.source, self.loss, forged,
                expected_report_sha256=quality._digest(forged), **self.options())
        options = self.options(); options['peer'] = 'other-worker'
        with self.assertRaises(ValueError):
            quality.verify_quality(self.source, self.loss, data, expected_report_sha256=quality._digest(data), **options)

    def test_bounded_readers_reject_symlink_fifo_and_oversized_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); path = root/'loss'; path.write_bytes(b'')
            self.assertEqual(quality._read(path, 10), b'')
            link = root/'link'; link.symlink_to(path)
            with self.assertRaises(OSError): quality._read(link, 10)
            fifo = root/'fifo'; os.mkfifo(fifo)
            with self.assertRaises(ValueError): quality._read(fifo, 10)
            path.write_bytes(b'01234567890')
            with self.assertRaises(ValueError): quality._read(path, 10)
        with self.assertRaises(ValueError): self.review(b' '*(quality.MAX_LOSS_BYTES+1))

    def test_native_cli_private_retention_complete_replay_and_existing_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary)/'quality.json'
            args = [sys.executable, str(ROOT/'capture_quality.py')]
            common = [str(ROOT/'examples/connections.jsonl'), str(ROOT/'examples/capture-loss.jsonl'),
                '--scope','synthetic','--peer','fixture-worker','--min-resets','3','--window-seconds','60',
                '--expected-source-sha256',quality._digest(self.source),'--expected-loss-sha256',quality._digest(self.loss)]
            made = subprocess.run([*args,'review',*common,'--output',str(report)], capture_output=True, text=True, timeout=10)
            self.assertEqual(made.returncode, 0, made.stderr)
            self.assertEqual(os.stat(report).st_mode & 0o777, 0o600)
            original = report.read_bytes()
            verified = subprocess.run([*args,'verify',*common,str(report),'--expected-report-sha256',quality._digest(original)],
                                      capture_output=True, text=True, timeout=10)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertNotIn('Cfixture', verified.stdout)
            collision = subprocess.run([*args,'review',*common,'--output',str(report)], capture_output=True, text=True, timeout=10)
            self.assertEqual(collision.returncode, 2); self.assertFalse(collision.stdout)
            self.assertEqual(report.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
