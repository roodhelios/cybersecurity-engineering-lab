"""Original text/gzip lineage with unchanged application and capture review rules."""

from contextlib import redirect_stderr, redirect_stdout
import copy
import gzip
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import zeek_text_case as workflow


class OriginalTextCaseTests(unittest.TestCase):
    def setUp(self):
        self.inputs = [(ROOT/'examples'/name).read_bytes() for name in
                       ('connections.log', 'application-context.json', 'capture-loss.jsonl')]
        self.settings = dict(scope='synthetic', peer='fixture-worker', min_resets=3,
            window_seconds=60, context_skew_seconds=2, **{
                'expected_'+name+'_sha256':workflow.quality._digest(raw)
                for name, raw in zip(('source', 'context', 'loss'), self.inputs)})
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def review(self, inputs=None, **settings):
        return workflow.review_text_case(*(inputs or self.inputs), **(self.settings | settings))

    def verify(self, report, inputs=None, **settings):
        raw = workflow.quality._canonical(report)
        return workflow.verify_text_case(*(inputs or self.inputs), raw,
            expected_report_sha256=workflow.quality._digest(raw), **(self.settings | settings))

    def test_plain_text_case_retains_both_line_spaces_and_unchanged_native_findings(self):
        result = self.review()
        rows = result['original_finding_connections']
        self.assertEqual([x['original_line'] for x in rows], [9, 11, 13])
        self.assertEqual([x['derived_connection_line'] for x in rows], [1, 3, 5])
        self.assertEqual([x['connection_line'] for x in rows], [1, 3, 5])
        for row in rows:
            raw = self.inputs[0].splitlines()[row['original_line']-1]
            self.assertEqual(row['original_line_sha256'], workflow.quality._digest(raw))
        original = workflow.text.review_text(self.inputs[0],
            expected_input_sha256=self.settings['expected_source_sha256'], scope='synthetic',
            min_resets=3, window_seconds=60)
        self.assertEqual(result['connection_case']['application_review']['reset_review'], original['reset_review'])
        summary = self.verify(result)
        self.assertEqual(summary['matched_application_connections'], 2)
        self.assertEqual(summary['missing_application_connections'], 1)
        self.assertEqual(summary['capture_signal_counts'],
            dict(gap_or_loss_reported=1, no_ack_signal=1, no_measurement_supplied=1))
        self.assertEqual(summary['findings_suppressed'], 0)
        self.assertNotIn('Cfixture', json.dumps(summary))

    def test_gzip_reproduces_original_compressed_bytes_and_expanded_lineage(self):
        inputs = [gzip.compress(self.inputs[0], mtime=0), *self.inputs[1:]]
        pin = workflow.quality._digest(inputs[0])
        result = self.review(inputs, expected_source_sha256=pin)
        self.assertEqual(result['compression'], 'gzip')
        self.assertEqual(result['expanded_bytes'], len(self.inputs[0]))
        self.assertEqual(result['original_finding_connections'], self.review()['original_finding_connections'])
        self.verify(result, inputs, expected_source_sha256=pin)
        changed = [gzip.compress(self.inputs[0], mtime=1), *inputs[1:]]
        with self.assertRaises(ValueError): self.verify(result, changed, expected_source_sha256=pin)

    def test_all_three_independent_pins_precede_conversion(self):
        with patch.object(workflow.text, '_convert_text', side_effect=AssertionError('must not parse')):
            for field in ('source', 'context', 'loss'):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.review(**{'expected_'+field+'_sha256':'0'*64})

    def test_missing_context_and_measurements_stay_explicit(self):
        context = json.dumps(dict(schema_version=1, scope='synthetic', records=[])).encode()
        inputs = [self.inputs[0], context, b'']
        result = self.review(inputs, expected_context_sha256=workflow.quality._digest(context),
                             expected_loss_sha256=workflow.quality._digest(b''))
        rows = result['original_finding_connections']
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(x['application_context'] is None and x['measurement_line'] is None
                            and x['capture_signal']=='no_measurement_supplied' for x in rows))
        self.assertEqual(result['findings_suppressed'], 0)

    def test_repinning_edited_lineage_or_nested_claims_does_not_reproduce(self):
        report = self.review()
        for mutate in (
            lambda r:r['original_finding_connections'][0].update(original_line=1),
            lambda r:r['original_finding_connections'][0].update(measurement_line=100),
            lambda r:r['connection_case']['application_review'].update(missing_finding_connections=0),
            lambda r:r.update(sensor_association_verified=True),
            lambda r:r.update(source_sha256='0'*64)):
            changed = copy.deepcopy(report); mutate(changed)
            with self.assertRaises(ValueError): self.verify(changed)

    def test_original_comment_and_settings_changes_fail_complete_replay(self):
        report = self.review()
        inputs = [self.inputs[0].replace(b'#open\t', b'#open\tchanged-'), *self.inputs[1:]]
        with self.assertRaises(ValueError):
            self.verify(report, inputs, expected_source_sha256=workflow.quality._digest(inputs[0]))
        for settings in (dict(peer='other-worker'), dict(context_skew_seconds=3), dict(min_resets=4)):
            with self.subTest(settings=settings), self.assertRaises(ValueError): self.verify(report, **settings)

    def test_malformed_or_truncated_compressed_original_rejects(self):
        for raw in (b'not a text conn.log', gzip.compress(self.inputs[0])[:-5],
                    b'\x1f\x8b\x08\x00' + b'\x00'*6 + b'\x06' + b'\x00'*8):
            with self.subTest(length=len(raw)), self.assertRaises((ValueError, EOFError)):
                self.review([raw, *self.inputs[1:]], expected_source_sha256=workflow.quality._digest(raw))

    def test_cli_private_no_overwrite_replay_and_sanitized_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); paths = []
            for name, raw in zip(('source','context','loss'), self.inputs):
                p = root/name; p.write_bytes(raw); paths.append(p)
            report = root/'report.json'
            common = [str(p) for p in paths]
            for name, value in self.settings.items(): common += ['--'+name.replace('_','-'), str(value)]
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(workflow.main(['review', *common, '--output', str(report)]), 0)
                before = report.read_bytes()
                self.assertEqual(workflow.main(['review', *common, '--output', str(report)]), 2)
                self.assertEqual(workflow.main(['verify', *common, str(report),
                    '--expected-report-sha256', workflow.quality._digest(before)]), 0)
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(report.read_bytes(), before)
            paths[0].unlink(); paths[0].symlink_to(ROOT/'examples/connections.log')
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(workflow.main(['review', *common, '--output', str(root/'new.json')]), 2)
            self.assertEqual(out.getvalue(), ''); self.assertNotIn(str(root), err.getvalue())
            self.assertFalse((root/'new.json').exists())

    def test_documented_temporary_exercise(self):
        self.assertEqual(workflow.exercise()['status'], 'zeek_text_evidence_case_exercise_passed')


if __name__ == '__main__': unittest.main()
