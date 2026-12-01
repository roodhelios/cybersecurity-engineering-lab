"""Combined review binds all originals without converting claims into corroboration."""

from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import evidence_case as case
import tcp_reset_review as reset


class EvidenceCaseTests(unittest.TestCase):
    def setUp(self):
        self.inputs = [(ROOT/'examples'/name).read_bytes() for name in
                       ('connections.jsonl', 'application-context.json', 'capture-loss.jsonl')]
        self.settings = dict(scope='synthetic', peer='fixture-worker', min_resets=3,
                             window_seconds=60, context_skew_seconds=2)
        for name, data in zip(('source', 'context', 'loss'), self.inputs):
            self.settings['expected_'+name+'_sha256'] = case.quality._digest(data)
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def review(self, **settings):
        return case.review_case(*self.inputs, **(self.settings | settings))

    def test_joint_rows_preserve_native_findings_and_missing_states(self):
        report = self.review()
        self.assertEqual(report['application_review']['reset_review'],
                         reset.review_bytes(self.inputs[0], scope='synthetic'))
        self.assertEqual(report['application_review']['reset_review'], report['capture_quality_review']['reset_review'])
        rows = report['finding_connections']
        self.assertEqual([r['measurement_line'] for r in rows], [1, 2, None])
        self.assertEqual(sum(r['application_context'] is None for r in rows), 1)
        for field in ('association_verified', 'clock_alignment_verified', 'reset_cause_verified'):
            self.assertIs(report[field], False)
        self.assertEqual(report['findings_suppressed'], 0)

    def test_complete_report_replay_rejects_repinned_changes(self):
        report = self.review()
        for field, value in (('finding_connections', []), ('model_sha256', '0'*64),
                             ('association_verified', True), ('findings_suppressed', 1)):
            changed = dict(report); changed[field] = value
            data = case.quality._canonical(changed)
            with self.subTest(field=field), self.assertRaises(ValueError):
                case.verify_case(*self.inputs, data, expected_report_sha256=case.quality._digest(data), **self.settings)

    def test_every_original_and_independent_setting_is_required(self):
        for field in ('expected_source_sha256', 'expected_context_sha256', 'expected_loss_sha256'):
            with self.subTest(field=field), self.assertRaises(ValueError): self.review(**{field:'0'*64})
        report = case.quality._canonical(self.review())
        for override in ({'peer':'other-peer'}, {'min_resets':4}, {'window_seconds':61},
                         {'context_skew_seconds':3}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                case.verify_case(*self.inputs, report, expected_report_sha256=case.quality._digest(report),
                                 **(self.settings | override))

    def test_no_findings_preserves_context_without_inventing_joint_rows(self):
        report = self.review(min_resets=10)
        self.assertEqual(report['finding_connections'], [])
        self.assertEqual(report['application_review']['context_record_count'], 3)
        self.assertEqual(report['capture_quality_review']['loss_record_count'], 3)

    def test_native_reference_mismatch_rejects(self):
        capture = case.quality.review_quality(self.inputs[0], self.inputs[2],
            **{k:v for k,v in self.settings.items() if k not in ('expected_context_sha256','context_skew_seconds')})
        capture['finding_quality'][0]['evidence'][0]['uid'] = 'different'
        with patch.object(case.quality, 'review_quality', return_value=capture), self.assertRaises(ValueError):
            self.review()

    def test_pin_limit_and_strict_json_reject(self):
        data = case.quality._canonical(self.review())
        with self.assertRaises(ValueError):
            case.verify_case(*self.inputs, data, expected_report_sha256='0'*64, **self.settings)
        with patch.object(case, 'MAX_REPORT_BYTES', 1), self.assertRaises(ValueError): self.review()
        malformed = b'{"a":1,"a":2}'
        with self.assertRaises(ValueError):
            case.verify_case(*self.inputs, malformed, expected_report_sha256=case.quality._digest(malformed), **self.settings)

    def test_cli_private_publication_replay_and_collision(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); paths=[]
            for index, data in enumerate(self.inputs):
                path=root/str(index);path.write_bytes(data);paths.append(str(path))
            options=[]
            for key,value in self.settings.items(): options += ['--'+key.replace('_','-'),str(value)]
            output=root/'case.json';stdout=StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(case.main(['review',*paths,*options,'--output',str(output)]),0)
            digest=json.loads(stdout.getvalue())['report_sha256']
            self.assertEqual(output.stat().st_mode & 0o777,0o600)
            with redirect_stdout(StringIO()):
                self.assertEqual(case.main(['verify',*paths,str(output),*options,'--expected-report-sha256',digest]),0)
            before=output.read_bytes();stderr=StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(case.main(['review',*paths,*options,'--output',str(output)]),2)
            self.assertEqual(output.read_bytes(),before);self.assertNotIn(temporary,stderr.getvalue())
            for path,data in zip(paths,self.inputs): self.assertEqual(Path(path).read_bytes(),data)
        self.assertEqual(case.exercise()['status'],'tcp_reset_evidence_case_exercise_passed')


if __name__ == '__main__': unittest.main()
