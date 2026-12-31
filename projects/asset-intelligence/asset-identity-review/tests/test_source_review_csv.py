"""Constrained group tables retain source requirements and reproduce completely."""

from contextlib import redirect_stdout, redirect_stderr
import csv
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import asset_review_csv as legacy
import source_review_csv as table


class ConstrainedCSVTests(unittest.TestCase):
    def setUp(self):
        self.paths=[ROOT/'examples'/name for name in ('cloud.json','endpoint.json')]
        self.originals=[p.read_bytes() for p in self.paths]
        self.requirements=(ROOT/'examples/source-requirements.json').read_bytes()
        self.settings=dict(scope='synthetic',namespace='synthetic-assets',
            expected_requirements_sha256=hashlib.sha256(self.requirements).hexdigest())
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start();self.addCleanup(guard.stop)

    def test_complete_rows_preserve_legacy_conflicts_and_add_constraint_bindings(self):
        data,summary=table.export_table(self.originals,self.requirements,**self.settings)
        ordinary,_=legacy.export_csv(self.originals,scope='synthetic',namespace='synthetic-assets')
        rows=list(csv.DictReader(StringIO(data.decode())));old=list(csv.DictReader(StringIO(ordinary.decode())))
        self.assertEqual(len(rows),6)
        self.assertEqual([{key:row[key] for key in legacy.COLUMNS} for row in rows],old)
        self.assertEqual(sum(row['identity_status']=='unresolved_identity_conflict' for row in rows),2)
        self.assertEqual(summary['unresolved_component_count'],1)
        for row in rows:
            self.assertEqual(row['requirements_sha256'],self.settings['expected_requirements_sha256'])
            self.assertEqual(row['constrained_review_sha256'],summary['constrained_review_sha256'])
            self.assertEqual(row['source_authenticity_verified'],'false')
        self.assertFalse(summary['source_authenticity_verified'])
        self.assertNotIn('hostname_claims',summary)

    def test_ungranted_identifier_and_changed_original_reject_before_export(self):
        changed=json.loads(self.requirements);changed['sources'][1]['allowed_identifier_kinds']=['hardware_id']
        changed=json.dumps(changed).encode()
        with self.assertRaises(ValueError):
            table.export_table(self.originals,changed,**(self.settings|dict(expected_requirements_sha256=hashlib.sha256(changed).hexdigest())))
        with self.assertRaises(ValueError):
            table.export_table([self.originals[0]+b' ',self.originals[1]],self.requirements,**self.settings)
        with self.assertRaises(ValueError):
            table.export_table(self.originals,self.requirements,**(self.settings|dict(expected_requirements_sha256='0'*64)))

    def test_complete_recipient_replay_rejects_repinned_filtering_and_reordering(self):
        data,_=table.export_table(self.originals,self.requirements,**self.settings)
        receipt=table.verify_table(self.originals,self.requirements,data,
            expected_csv_sha256=hashlib.sha256(data).hexdigest(),**self.settings)
        self.assertEqual(receipt['status'],'source_constrained_identity_csv_reproduced')
        lines=data.splitlines(keepends=True)
        for changed in (b''.join(lines[:-1]),b''.join([lines[0],*reversed(lines[1:])])):
            with self.assertRaises(ValueError):
                table.verify_table(self.originals,self.requirements,changed,
                    expected_csv_sha256=hashlib.sha256(changed).hexdigest(),**self.settings)

    def test_empty_sources_still_validate_requirements_and_write_only_header(self):
        documents=[json.loads(raw) for raw in self.originals]
        for doc in documents:doc['assets']=[]
        originals=[json.dumps(doc).encode() for doc in documents]
        requirements=json.loads(self.requirements)
        for source,raw in zip(requirements['sources'],originals):source['expected_original_sha256']=hashlib.sha256(raw).hexdigest()
        requirements=json.dumps(requirements).encode();settings=self.settings|dict(expected_requirements_sha256=hashlib.sha256(requirements).hexdigest())
        data,result=table.export_table(originals,requirements,**settings)
        self.assertEqual(len(data.splitlines()),1);self.assertEqual(result['group_count'],0)
        self.assertEqual(result['record_count'],0)
        table.verify_table(originals,requirements,data,expected_csv_sha256=hashlib.sha256(data).hexdigest(),**settings)

    def test_actual_cli_private_creation_replay_and_preservation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);output=root/'review.csv'
            common=[str(p) for p in self.paths]+['--requirements',str(ROOT/'examples/source-requirements.json'),
                '--expected-requirements-sha256',self.settings['expected_requirements_sha256'],
                '--scope','synthetic','--namespace','synthetic-assets']
            args=['create',*common,'--output',str(output)]
            with redirect_stdout(StringIO()) as out:self.assertEqual(table.main(args),0)
            self.assertEqual(json.loads(out.getvalue())['group_count'],6)
            self.assertNotIn(str(root),out.getvalue());self.assertEqual(output.stat().st_mode&0o777,0o600)
            saved=output.read_bytes()
            with redirect_stdout(StringIO()):self.assertEqual(table.main(['verify',*common,'--csv',str(output),
                '--expected-csv-sha256',hashlib.sha256(saved).hexdigest()]),0)
            with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:self.assertEqual(table.main(args),2)
            self.assertEqual(out.getvalue(),'');self.assertNotIn(str(root),err.getvalue());self.assertEqual(output.read_bytes(),saved)
            output.unlink();output.symlink_to(self.paths[0])
            with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(table.main(args),2)
            self.assertEqual(self.paths[0].read_bytes(),self.originals[0])

    def test_demo(self):
        with redirect_stdout(StringIO()) as out:self.assertEqual(table.main(['demo']),0)
        value=json.loads(out.getvalue());self.assertTrue(value['repinned_filtered_table_rejected'])
        self.assertFalse(value['artifacts_retained'])


if __name__=='__main__':unittest.main()
