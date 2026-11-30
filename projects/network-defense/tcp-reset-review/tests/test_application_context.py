"""Context labels are synthetic claims and never suppress recorded reset findings."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import application_context as context
import tcp_reset_review as reset


class ApplicationContextTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT/'examples/connections.jsonl').read_bytes()
        self.context = (ROOT/'examples/application-context.json').read_bytes()
        self.options = dict(scope='synthetic', min_resets=3, window_seconds=60, context_skew_seconds=2,
            expected_source_sha256=context._digest(self.source), expected_context_sha256=context._digest(self.context))
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def review(self, data=None, **changes):
        selected = self.context if data is None else data
        options = dict(self.options, expected_context_sha256=context._digest(selected)); options.update(changes)
        return context.review_context(self.source, selected, **options)

    def changed(self, mutate):
        value = json.loads(self.context); mutate(value)
        return json.dumps(value).encode()

    def test_all_findings_preserved_and_missing_context_is_explicit(self):
        result = self.review(); base = reset.review_bytes(self.source, scope='synthetic')
        self.assertEqual(result['reset_review'], base)
        self.assertEqual((result['matched_finding_connections'], result['missing_finding_connections']), (2, 1))
        self.assertEqual(result['context_outside_selected_findings'], 1)
        self.assertEqual(result['finding_outcome_claim_counts'], {'intentional_close':1, 'upstream_failure':1})
        evidence = result['findings'][0]['evidence']
        self.assertEqual([e['line'] for e in evidence], [1, 3, 5])
        self.assertEqual([e['application_context']['context_record_index'] if e['application_context'] else None
                          for e in evidence], [1, 0, None])
        self.assertEqual(evidence[1]['application_context']['absolute_skew_microseconds'], 1000000)
        self.assertFalse(result['reset_cause_verified']); self.assertFalse(result['uid_association_verified'])

    def test_empty_context_and_explicit_unknown_do_not_resolve_findings(self):
        result = self.review(self.changed(lambda d:d.update(records=[])))
        self.assertEqual(result['missing_finding_connections'], 3)
        data = self.changed(lambda d:d['records'][0].update(outcome='unknown'))
        result = self.review(data)
        self.assertEqual(result['finding_outcome_claim_counts']['unknown'], 1)
        self.assertEqual(len(result['findings']), 1)

    def test_all_input_pins_precede_parsing(self):
        with patch.object(reset, 'review_bytes', side_effect=AssertionError('source parse forbidden')):
            for key in ('expected_source_sha256', 'expected_context_sha256'):
                with self.assertRaises(ValueError): self.review(**{key:'0'*64})

    def test_skew_inclusive_microsecond_boundary_and_future_or_old_context(self):
        for value in ('1793235632.000000', '1793235628.000000'):
            data = self.context.replace(b'1793235631', value.encode())
            self.assertEqual(self.review(data)['matched_finding_connections'], 2)
        for value in ('1793235632.000001', '1793235627.999999', '1793235630.0000001', '-1', 'true'):
            with self.assertRaises(ValueError): self.review(self.context.replace(b'1793235631', value.encode()))
        for bound in (True, -1, 301, 0.5):
            with self.assertRaises(ValueError): self.review(context_skew_seconds=bound)

    def test_unknown_duplicate_non_tcp_and_unsupported_outcome_reject(self):
        changes = [lambda d:d['records'][0].update(uid='absent'),
            lambda d:d['records'].append(copy.deepcopy(d['records'][0])),
            lambda d:d['records'][0].update(outcome='attack_confirmed'),
            lambda d:d['records'][0].update(extra='unselected'),
            lambda d:d.update(scope='owned'), lambda d:d.update(schema_version=True)]
        for change in changes:
            with self.assertRaises(ValueError): self.review(self.changed(change))
        source = self.source.replace(b'"proto":"tcp"', b'"proto":"udp"', 1)
        with self.assertRaises(ValueError):
            context.review_context(source, self.context, **dict(self.options, expected_source_sha256=context._digest(source)))

    def test_duplicate_keys_nonfinite_json_and_context_bounds_reject(self):
        for data in (b'{"scope":"synthetic","scope":"owned"}', b'{"x":NaN}', b'[]', b'\xff',
                     b' '*(context.MAX_CONTEXT_BYTES+1)):
            with self.assertRaises((ValueError, UnicodeError)): self.review(data)

    def test_source_lf_crlf_and_json_whitespace_keep_exact_native_lineage(self):
        for source in (self.source.replace(b'\n', b'\r\n'), self.source.replace(b',"history"', b',\r "history"')):
            options = dict(self.options, expected_source_sha256=context._digest(source))
            result = context.review_context(source, self.context, **options)
            self.assertEqual(result['reset_review'], reset.review_bytes(source, scope='synthetic'))
            self.assertEqual([e['line'] for e in result['findings'][0]['evidence']], [1, 3, 5])

    def test_complete_report_replay_and_rehashed_forgery_reject(self):
        report = self.review(); data = context._render(report)
        result = context.verify_context(self.source, self.context, data,
            expected_report_sha256=context._digest(data), **self.options)
        self.assertEqual(result['finding_count'], 1)
        for private in ('198.51.100.20', 'Cfixture1', 'intentional_close', 'evidence'):
            self.assertNotIn(private, json.dumps(result))
        for mutate in (lambda d:d.update(reset_cause_verified=True),
                       lambda d:d['findings'].clear(), lambda d:d.update(missing_finding_connections=0),
                       lambda d:d['findings'][0]['evidence'][0]['application_context'].update(context_record_index=0)):
            changed = copy.deepcopy(report); mutate(changed); forged = context._render(changed)
            with self.assertRaises(ValueError):
                context.verify_context(self.source, self.context, forged,
                    expected_report_sha256=context._digest(forged), **self.options)

    def test_native_cli_retention_replay_output_collision_and_redacted_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); source = root/'source'; claims = root/'context'; report = root/'review'
            source.write_bytes(self.source); claims.write_bytes(self.context)
            common = [str(source), str(claims)]
            for key, value in self.options.items(): common += ['--'+key.replace('_','-'), str(value)]
            command = [sys.executable, '-S', str(ROOT/'application_context.py')]
            r = subprocess.run(command+['review', *common, '--output', str(report)], capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, r.stderr); summary = json.loads(r.stdout)
            self.assertEqual(report.stat().st_mode & 0o777, 0o600); before = report.read_bytes()
            r = subprocess.run(command+['verify', *common, str(report), '--expected-report-sha256', summary['report_sha256']],
                               capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)['status'], 'tcp_reset_context_reproduced')
            r = subprocess.run(command+['review', *common, '--output', str(report)], capture_output=True, text=True, timeout=15)
            self.assertEqual(r.returncode, 2); self.assertEqual(r.stdout, '')
            self.assertNotIn(str(root), r.stderr); self.assertEqual(report.read_bytes(), before)
            self.assertEqual(source.read_bytes(), self.source); self.assertEqual(claims.read_bytes(), self.context)

    def test_report_pin_precedes_source_parse_and_failed_publish_cleans_staging(self):
        data = context._render(self.review())
        with patch.object(reset, 'review_bytes', side_effect=AssertionError('parse forbidden')):
            with self.assertRaises(ValueError):
                context.verify_context(self.source, self.context, data, expected_report_sha256='0'*64, **self.options)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'out'
            with patch.object(reset.os, 'link', side_effect=OSError('synthetic failure')):
                with self.assertRaises(OSError): reset._publish(path, data.decode())
            self.assertEqual(list(Path(temporary).iterdir()), [])


if __name__ == '__main__': unittest.main()
