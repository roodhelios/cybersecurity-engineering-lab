"""Recipient checks retain original row lineage and never select an operational identity."""

from contextlib import redirect_stdout, redirect_stderr
import hashlib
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
sys.path.insert(0,str(ROOT))
import osquery_review as review
import osquery_receipt as receipt
from demo_osquery_review import CONTEXT_PIN


def sha(data): return hashlib.sha256(data).hexdigest()


class OsqueryReceiptTests(unittest.TestCase):
    def setUp(self):
        self.export = (ROOT/'examples/osquery-system-info.json').read_bytes()
        self.context = (ROOT/'examples/osquery-context.json').read_bytes()
        self.peers = [(ROOT/'examples/osquery-peer.json').read_bytes()]
        self.document = review.review_export(self.export,self.context,self.peers,expected_context_sha256=CONTEXT_PIN)
        self.report = json.dumps(self.document,sort_keys=True,indent=2).encode() + b'\n'

    def options(self):
        return dict(expected_export_sha256=sha(self.export),expected_context_sha256=sha(self.context),
            expected_peer_sha256=[sha(p) for p in self.peers],expected_report_sha256=sha(self.report),
            namespace='synthetic-assets',scope='synthetic')

    def verify(self, **changes):
        with patch('socket.socket',side_effect=AssertionError('network forbidden')):
            return receipt.verify(self.export,self.context,self.peers,self.report,**(self.options() | changes))

    def test_complete_replay_counts_raw_derived_lineage_and_minimized_result(self):
        result = self.verify()
        self.assertEqual((result['record_count'],result['group_count'],result['matched_group_count']),(4,3,1))
        self.assertEqual(result['original_row_count'],2)
        self.assertTrue(result['complete_review_reproduced'])
        self.assertEqual(result['original_export_sha256'],self.document['native_import']['original_export_sha256'])
        self.assertNotEqual(result['original_export_sha256'],self.document['native_import']['derived_source_sha256'])
        for name in ('collector_executed','source_authenticated','physical_identity_verified','current_state_verified','ownership_accepted'):
            self.assertFalse(result[name])
        for value in ('web.example.test','omitted-fixture-serial','synthetic-assets','system-info-row-1'):
            self.assertNotIn(value,json.dumps(result))
        self.assertEqual(result,self.verify())

    def test_every_pin_precedes_context_or_event_parsing(self):
        for changes in (dict(expected_report_sha256='0'*64),dict(expected_context_sha256='0'*64),
                        dict(expected_export_sha256='0'*64),dict(expected_peer_sha256=['0'*64])):
            with patch.object(review,'read_context',side_effect=AssertionError('must not interpret')):
                with self.assertRaises(ValueError):self.verify(**changes)
        for pins in ([],['0'*64]*2):
            with self.assertRaises(ValueError):self.verify(expected_peer_sha256=pins)

    def test_namespace_and_scope_are_independent_selections(self):
        for change in (dict(namespace='other-assets'),dict(scope='owned'),dict(namespace='../outside')):
            with self.assertRaises(ValueError):self.verify(**change)

    def test_recomputed_report_pin_cannot_hide_any_changed_field_or_json_type(self):
        original = self.report
        for field in ('groups','findings','inputs','native_import'):
            value = json.loads(original);del value[field]
            self.report = review._canonical(value)
            with self.assertRaises(ValueError):self.verify()
        for value in (dict(self.document,schema_version=True),dict(self.document,unexpected=True)):
            self.report = review._canonical(value)
            with self.assertRaises(ValueError):self.verify()
        value = json.loads(original);value['native_import']['original_row_count'] = 1
        self.report = review._canonical(value)
        with self.assertRaises(ValueError):self.verify()

    def test_ordered_peer_originals_are_required_even_with_new_sender_pins(self):
        other = json.loads(self.peers[0]);other['source_id'] = 'another-source';other['assets'] = []
        self.peers.append(review._canonical(other))
        self.report = review._canonical(review.review_export(self.export,self.context,self.peers,expected_context_sha256=CONTEXT_PIN))
        old_pins = self.options()['expected_peer_sha256'];self.peers.reverse()
        with self.assertRaises(ValueError):self.verify(expected_peer_sha256=old_pins)
        with self.assertRaises(ValueError):self.verify()
        self.peers.reverse();self.assertTrue(self.verify()['complete_review_reproduced'])

    def test_omitted_columns_still_bind_original_export_bytes_and_conflicts_stay_unresolved(self):
        rows = json.loads(self.export);rows[0]['cpu_logical_cores'] = 999
        self.export = review._canonical(rows)
        context = json.loads(self.context);context['expected_export_sha256'] = sha(self.export);self.context = review._canonical(context)
        with self.assertRaises(ValueError):self.verify()
        peer = json.loads(self.peers[0]);first = peer['assets'][0]
        peer['assets'].append(dict(first,source_record_id='conflicting-cloud',identifiers={
            **first['identifiers'],'cloud_resource_id':'arn:aws:ec2:us-east-1:111122223333:instance/i-0123456789abcdef1'}))
        self.peers = [review._canonical(peer)]
        self.report = review._canonical(review.review_export(self.export,self.context,self.peers,
            expected_context_sha256=sha(self.context)))
        result = self.verify()
        self.assertEqual(result['unresolved_component_count'],1)
        self.assertEqual(result['matched_group_count'],0)

    def test_malformed_duplicate_nonfinite_and_report_bound_reject(self):
        for data in (b'{"x":1,"x":2}',b'{"x":NaN}',b'\xff',b'[]'):
            self.report = data
            with self.assertRaises((ValueError,UnicodeError)):self.verify()
        with patch.object(review,'MAX_REPORT_BYTES',1),self.assertRaises(ValueError):self.verify()

    def test_real_cli_private_confirmation_nooverwrite_fixed_errors_and_early_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name,data in [('export',self.export),('context',self.context),('peer',self.peers[0]),('report',self.report)]:
                (root/name).write_bytes(data)
            output = root/'receipt';args = [str(root/'export'),str(root/'context'),str(root/'report'),
                '--peer-source',str(root/'peer'),'--expected-peer-sha256',sha(self.peers[0]),
                '--expected-export-sha256',sha(self.export),'--expected-context-sha256',sha(self.context),
                '--expected-report-sha256',sha(self.report),'--namespace','synthetic-assets','--scope','synthetic',
                '--output',str(output)]
            with redirect_stdout(StringIO()) as out:self.assertEqual(receipt.main(args),0)
            for value in (str(root),'example.test',sha(self.report),'synthetic-assets'):self.assertNotIn(value,out.getvalue())
            self.assertEqual(output.stat().st_mode & 0o777,0o600);before = output.read_bytes()
            with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
                self.assertEqual(receipt.main(args),2)
            self.assertEqual(out.getvalue(),'');self.assertNotIn(str(root),err.getvalue());self.assertEqual(output.read_bytes(),before)
            bad = list(args);bad[bad.index('--expected-report-sha256')+1] = '0'*64
            calls = []
            def read(path,limit=None):
                calls.append(path);self.assertEqual(path,root/'report');return self.report
            with patch.object(review,'_read',side_effect=read),redirect_stderr(StringIO()):
                self.assertEqual(receipt.main(bad),2)
            self.assertEqual(calls,[root/'report'])
            link = root/'link';link.symlink_to(root/'report');bad[2] = str(link)
            with redirect_stderr(StringIO()):self.assertEqual(receipt.main(bad),2)
            self.assertEqual(output.read_bytes(),before)

    def test_dependency_free_help_and_existing_root_demo(self):
        root = ROOT.parents[2]
        child = subprocess.run([sys.executable,'-S',str(ROOT/'osquery_receipt.py'),'--help'],cwd=root,
            capture_output=True,text=True,timeout=10)
        self.assertEqual(child.returncode,0,child.stderr)
        child = subprocess.run([sys.executable,'-S','-m','lab','run','osquery-hosts'],cwd=root,
            capture_output=True,text=True,timeout=20)
        self.assertEqual(child.returncode,0,child.stderr)
        value = json.loads(child.stdout);self.assertTrue(value['complete_recipient_reproduced'])
        self.assertTrue(value['repinned_lineage_edit_rejected'])
        self.assertEqual(value['negative_cases_rejected'],2)


if __name__ == '__main__':unittest.main()
