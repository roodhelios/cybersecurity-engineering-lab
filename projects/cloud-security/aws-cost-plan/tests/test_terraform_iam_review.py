"""Retained findings and coverage reproduce only from the selected original plan."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from aws_cost_plan import terraform_iam_review as retained
from aws_cost_plan import terraform_iam


class RetainedTerraformTests(unittest.TestCase):
    def setUp(self):
        self.data=(ROOT/'examples/terraform-plan-iam.json').read_bytes()
        self.settings=dict(expected_input_sha256=retained._sha(self.data),scope='synthetic',require_policy=True)
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start();self.addCleanup(guard.stop)

    def create(self, data=None, **changes):
        return retained.build_review(self.data if data is None else data,**(self.settings|changes))

    def verify(self, raw, **changes):
        return retained.verify_review(self.data,raw,expected_report_sha256=retained._sha(raw),**(self.settings|changes))

    def test_complete_review_keeps_unchanged_rule_results_and_current_model(self):
        document=self.create();legacy=terraform_iam.assess_terraform_plan(terraform_iam.load_terraform_json(self.data))
        self.assertEqual(document['findings'],[finding.to_dict() for finding in legacy.findings])
        self.assertEqual(document['coverage']['policies_reviewed'],legacy.policies_reviewed)
        self.assertEqual(document['input_bytes'],len(self.data));self.assertEqual(len(document['model_sha256']),64)
        self.assertEqual(self.verify(retained._render(document)),document)
        for key in ('source_authenticated','aws_account_accessed','effective_permissions_verified'):
            self.assertFalse(document[key])

    def test_repinned_omitted_added_or_modified_fields_cannot_reproduce(self):
        original=self.create()
        for key,value in [('coverage',{}),('scope','owned'),('require_policy',False),('extra','ignored'),
                          ('source_authenticated',True),('model_sha256','0'*64),('schema_version',True)]:
            changed=original|{key:value}
            with self.subTest(key=key),self.assertRaises(ValueError):self.verify(retained._render(changed))
        with patch.object(retained,'_model',return_value='0'*64),self.assertRaises(ValueError):
            self.verify(retained._render(original))

    def test_independent_pins_precede_parsing_and_changed_unused_plan_bytes_reject(self):
        raw=retained._render(self.create())
        with patch.object(terraform_iam,'load_terraform_json',side_effect=AssertionError('must not parse')):
            with self.assertRaises(ValueError):self.create(expected_input_sha256='0'*64)
            with self.assertRaises(ValueError):
                retained.verify_review(self.data,raw,expected_report_sha256='0'*64,**self.settings)
        changed=self.data+b'\n'
        with self.assertRaises(ValueError):
            retained.verify_review(changed,raw,expected_report_sha256=retained._sha(raw),
                **(self.settings|dict(expected_input_sha256=retained._sha(changed))))

    def test_invalid_reports_plan_grammar_and_bounds_reject(self):
        for raw in (b'{"duplicate":1,"duplicate":2}',b'{"x":NaN}',b'[]',b'\xff'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):self.verify(raw)
        for raw in (b'{}',b'{"format_version":"1.2","format_version":"1.0"}',b'\xff'):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                self.create(raw,expected_input_sha256=retained._sha(raw))
        with patch.object(retained,'MAX_PLAN_BYTES',1),self.assertRaises(ValueError):self.create()
        with patch.object(retained,'MAX_REPORT_BYTES',1),self.assertRaises(ValueError):retained._render({'value':'large'})

    def test_no_policy_is_explicit_coverage_and_strict_mode_rejects(self):
        plan=dict(format_version='1.2',planned_values=dict(root_module=dict(resources=[
            dict(address='aws_iam_role.fixture',type='aws_iam_role',mode='managed',values={})])))
        raw=json.dumps(plan).encode()
        report=self.create(raw,expected_input_sha256=retained._sha(raw),require_policy=False)
        self.assertEqual(report['coverage'],dict(planned_resources=1,policies_reviewed=0,resources_outside_scope=1))
        with self.assertRaises(ValueError):self.create(raw,expected_input_sha256=retained._sha(raw))

    def test_actual_file_cli_keeps_findings_exit_and_private_exclusive_publication(self):
        value=json.loads(self.data)
        value['planned_values']['root_module']['resources'][0]['values']['policy']=json.dumps(
            dict(Version='2012-10-17',Statement=dict(Effect='Allow',Action='*',Resource='*')))
        data=json.dumps(value).encode()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'plan.json';source.write_bytes(data);output=root/'review.json'
            common=[str(source),'--expected-input-sha256',retained._sha(data),'--scope','synthetic','--require-policy']
            create=['create',*common,'--output',str(output)]
            with redirect_stdout(StringIO()) as out:self.assertEqual(retained.main(create),1)
            summary=json.loads(out.getvalue());self.assertGreater(summary['finding_count'],0)
            self.assertNotIn('read_reports',out.getvalue());self.assertNotIn(str(root),out.getvalue())
            self.assertEqual(output.stat().st_mode&0o777,0o600);saved=output.read_bytes()
            altered=json.loads(saved);altered['findings'].pop()
            edited=retained._render(altered)
            with self.assertRaises(ValueError):
                retained.verify_review(data,edited,expected_report_sha256=retained._sha(edited),
                    expected_input_sha256=retained._sha(data),scope='synthetic',require_policy=True)
            verify=['verify',*common,str(output),'--expected-report-sha256',retained._sha(saved)]
            with redirect_stdout(StringIO()):self.assertEqual(retained.main(verify),1)
            for case in ('existing','symlink','malformed'):
                if case=='symlink':output.unlink();output.symlink_to(source)
                if case=='malformed':output.unlink();source.write_bytes(b'invalid')
                with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
                    self.assertEqual(retained.main(create),2)
                self.assertEqual(out.getvalue(),'');self.assertNotIn(str(root),err.getvalue())
                if case=='malformed':self.assertFalse(output.exists())
            self.assertEqual(saved,retained._render(self.create(data,expected_input_sha256=retained._sha(data)))+b'\n')

    def test_fresh_no_site_demo_runs_from_another_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run([sys.executable,'-S',str(ROOT/'demo_terraform_iam_review.py')],
                cwd=directory,capture_output=True,text=True,timeout=15)
            self.assertEqual((result.returncode,result.stderr),(0,''))
            self.assertTrue(json.loads(result.stdout)['received_report_reproduced'])
            self.assertEqual(list(Path(directory).iterdir()),[])


if __name__=='__main__':unittest.main()
