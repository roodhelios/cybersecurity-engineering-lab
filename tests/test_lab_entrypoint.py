"""Root navigation delegates only to reviewed, bundled offline commands."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lab.__main__ import EXERCISES, ROOT, main


class LabEntryPointTests(unittest.TestCase):
    def test_area_and_declared_dependency_filters_preserve_catalog_order(self):
        with patch('lab.__main__.subprocess.run', side_effect=AssertionError('must not execute')):
            def rows(*flags):
                with redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(['list','--format','json',*flags]),0)
                return json.loads(output.getvalue())['exercises']
            all_rows=rows()
            network=rows('--area','network-defense','--dependencies','standard-library')
            self.assertEqual([row['name'] for row in network],
                ['tcp-reset-text-handoff','tcp-reset-text-case','tcp-reset-case',
                 'tcp-reset-quality','tcp-reset-context','arp-compare'])
            standard=rows('--dependencies','standard-library');optional=rows('--dependencies','optional')
            self.assertEqual(len(standard),16);self.assertEqual(len(optional),13)
            self.assertEqual({row['name'] for row in standard+optional},{row['name'] for row in all_rows})
            self.assertEqual(rows('--area','cloud-security','--dependencies','optional'),[])
            self.assertEqual([row['name'] for row in rows('--area','malware-analysis')],
                             ['malware-note-coverage','malware-notes'])
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main(['list','--area','cloud-security','--dependencies','optional']),0)
            self.assertIn('No bundled exercises match',output.getvalue())

    def test_filtered_listing_without_packages_rejects_unknown_area_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            args=[sys.executable,'-S',str(ROOT/'lab/__main__.py'),'list','--area','network-defense',
                  '--dependencies','standard-library','--format','json']
            result=subprocess.run(args,cwd=directory,capture_output=True,text=True,timeout=10)
            self.assertEqual((result.returncode,result.stderr),(0,''))
            self.assertEqual(len(json.loads(result.stdout)['exercises']),6)
            args[args.index('network-defense')]='../../untrusted'
            rejected=subprocess.run(args,cwd=directory,capture_output=True,text=True,timeout=10)
            self.assertEqual(rejected.returncode,2);self.assertEqual(rejected.stdout,'')
            self.assertEqual(list(Path(directory).iterdir()),[])

    def test_explain_maps_every_catalog_entry_without_execution(self):
        with patch('lab.__main__.subprocess.run', side_effect=AssertionError('must not execute')):
            for name, command, dependencies, description in EXERCISES:
                with self.subTest(name=name), redirect_stdout(StringIO()) as output:
                    self.assertEqual(main(['explain', name, '--format', 'json']), 0)
                    row = json.loads(output.getvalue())
                    self.assertEqual(row['command'], ['python', *command])
                    self.assertEqual(row['dependencies'], dependencies)
                    self.assertEqual(row['description'], description)
                    self.assertTrue((ROOT/row['entrypoint']).is_file())
                    self.assertTrue((ROOT/row['guide']).is_file())
                    self.assertFalse(Path(row['entrypoint']).is_absolute())
                    self.assertFalse(row['executed']); self.assertFalse(row['dependencies_checked'])
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(main(['explain', 'dns-recipient']), 0)
        self.assertIn('requirements-auth.txt (not checked or installed)', output.getvalue())

    def test_explain_runs_without_site_packages_from_another_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, '-S', str(ROOT/'lab/__main__.py'),
                'explain', 'malware-notes', '--format', 'json'], cwd=directory,
                capture_output=True, text=True, timeout=10)
            self.assertEqual((result.returncode, result.stderr), (0, ''))
            row = json.loads(result.stdout)
            self.assertEqual(row['entrypoint'], 'projects/malware_analysis/report_summary.py')
            self.assertEqual(row['guide'], 'projects/malware_analysis/README.md')
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_listing_is_read_only_and_has_dependencies_without_running_exercises(self):
        with patch('lab.__main__.subprocess.run', side_effect=AssertionError('must not execute')):
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main(['list', '--format', 'json']), 0)
            rows = json.loads(output.getvalue())['exercises']
            self.assertEqual(len(rows), 29)
            self.assertEqual(len({row['name'] for row in rows}), 29)
            self.assertEqual(sum(row['dependencies'] == 'standard-library' for row in rows), 16)
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main(['list']), 0)
            self.assertIn('requirements-auth.txt', output.getvalue())

    def test_unlisted_commands_paths_and_extra_arguments_never_run(self):
        with patch('lab.__main__.subprocess.run', side_effect=AssertionError('must not execute')):
            for arguments in (['run', '../../other.py'], ['run', 'cloudtrail-archive', '--output', '/tmp/no'],
                              ['run', 'os.system'], ['list', '--form', 'json'],
                              ['explain', '../../other.py'], ['explain', 'dns-sources', '--output', '/tmp/no']):
                with self.subTest(arguments=arguments), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as result:
                    main(arguments)
                self.assertEqual(result.exception.code, 2)

    def test_delegation_preserves_exit_status_and_uses_fixed_root(self):
        for name, command, _, _ in EXERCISES:
            with self.subTest(name=name), patch('lab.__main__.subprocess.run') as runner:
                runner.return_value.returncode = 7
                self.assertEqual(main(['run', name]), 7)
                runner.assert_called_once_with([sys.executable, *command], cwd=ROOT, check=False)
        with patch('lab.__main__.subprocess.run', side_effect=OSError), redirect_stderr(StringIO()) as errors:
            self.assertEqual(main(['run', 'arp-compare']), 2)
        self.assertNotIn(str(ROOT), errors.getvalue())

    def test_actual_standard_library_commands_run_from_another_working_directory(self):
        expected = {'tcp-reset-text-handoff': 'zeek_case_handoff_exercise_passed',
                    'tcp-reset-text-case': 'zeek_text_evidence_case_exercise_passed',
                    'tcp-reset-case': 'tcp_reset_evidence_case_exercise_passed',
                    'tcp-reset-quality': 'tcp_reset_capture_quality_exercise_passed',
                    'tcp-reset-context': 'tcp_reset_context_exercise_passed',
                    'terraform-iam-coverage': 'terraform_iam_coverage_exercise_passed',
                    'cloudtrail-archive': 'cloudtrail_archive_exercise_passed',
                    'malware-note-coverage': 'note_coverage_exercise_passed',
                    'arp-compare': 'arp_comparison_exercise_passed', 'malware-notes': None,
                    'zeek-review': 'zeek_review_exercise_passed',
                    'mixed-jsonl-review': 'mixed_jsonl_review_exercise_passed',
                    'gzip-events': 'gzip_jsonl_exercise_passed',
                    'dns-sources': 'dns_source_review_exercise_passed',
                    'asset-identity': 'mock_asset_identity_exercise_passed',
                    'osquery-hosts': 'osquery_host_review_exercise_passed'}
        with tempfile.TemporaryDirectory() as directory:
            for name, status in expected.items():
                with self.subTest(name=name):
                    result = subprocess.run([sys.executable, '-S', str(ROOT/'lab/__main__.py'), 'run', name],
                        cwd=directory, capture_output=True, text=True, timeout=30)
                    self.assertEqual((result.returncode, result.stderr), (0, ''))
                    payload = json.loads(result.stdout)
                    if status: self.assertEqual(payload['status'], status)
                    else: self.assertEqual(payload['report_type'], 'behavior-note-coverage')
                    if name == 'malware-note-coverage':
                        self.assertTrue(payload['required_notes_present'])
                        self.assertTrue(payload['review_reproduced'])
                        self.assertEqual(payload['unreferenced_claims'], 1)
                        self.assertEqual(payload['missing_required_categories'], ['registry'])
                        self.assertFalse(payload['behavior_verified'])
                    if name == 'dns-sources':
                        self.assertEqual(payload['recipient_table_rows'], 4)
                        self.assertEqual(payload['recipient_table_status_counts'],
                            dict(agreement=1, disagreement=1, single_observation=1, not_observed=1))
                        self.assertEqual(payload['repinned_filtered_report'], 'rejected')
                        self.assertTrue(payload['existing_table_preserved'])
                    if name == 'terraform-iam-coverage':
                        self.assertEqual(payload['outside_scope']['strict_exit'], 2)
                        self.assertEqual(payload['scoped']['policies_reviewed'], 1)
                        self.assertEqual(payload['scoped']['resources_outside_scope'], 1)
                        self.assertEqual(payload['flagged']['finding_codes'], ['IAM001', 'IAM002'])
                    if name == 'mixed-jsonl-review':
                        self.assertEqual(payload['events_read'], 5)
                        self.assertEqual(payload['finding_count'], 1)
                        self.assertEqual(payload['zeek_evidence_lines'], [1, 4, 5, 6])
                        self.assertNotIn(payload['suricata_alert_line'], payload['zeek_evidence_lines'])
                        self.assertEqual(payload['recipient_status'], 'reproduced')
                        self.assertEqual(payload['repacked_gzip'], 'rejected')
            self.assertEqual(list(Path(directory).iterdir()), [])

    @unittest.skipUnless(importlib.util.find_spec('nacl'), 'optional native signing dependency unavailable')
    def test_actual_signing_exercises_use_the_same_interpreter(self):
        for name, _, dependencies, _ in EXERCISES:
            if dependencies == 'standard-library': continue
            with self.subTest(name=name):
                result = subprocess.run([sys.executable, '-m', 'lab', 'run', name], cwd=ROOT,
                    capture_output=True, text=True, timeout=30)
                self.assertEqual((result.returncode, result.stderr), (0, ''))
                self.assertIn('exercise_passed', json.loads(result.stdout)['status'])


if __name__ == '__main__': unittest.main()
