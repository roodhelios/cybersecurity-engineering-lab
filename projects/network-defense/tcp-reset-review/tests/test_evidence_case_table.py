"""Table review preserves complete-case checks and explicit missing evidence."""

from contextlib import redirect_stdout,redirect_stderr
import csv
import gzip
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
import test_evidence_case as fixtures
import evidence_case_table as table


class CaseTableTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.EvidenceCaseTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.report=table.case.quality._canonical(self.f.review())
        self.settings=self.f.settings|dict(expected_report_sha256=table.case.quality._digest(self.report))

    def render(self,**changes):
        return table.render_table(*self.f.inputs,self.report,**(self.settings|changes))

    def test_original_line_and_context_record_references_and_missing_states(self):
        data,checked=self.render();rows=list(csv.DictReader(io.StringIO(data.decode())))
        self.assertEqual([r['connection_line'] for r in rows],['1','3','5'])
        self.assertEqual([r['context_record_index'] for r in rows],['1','0',''])
        self.assertEqual([r['application_state'] for r in rows],['supplied','supplied','missing'])
        self.assertEqual([r['capture_signal'] for r in rows],
            ['gap_or_loss_reported','no_ack_signal','no_measurement_supplied'])
        self.assertEqual([r['measurement_line'] for r in rows],['1','2',''])
        self.assertEqual(checked['finding_count'],1)
        for omitted in (b'Cfixture',b'198.51.',b'fixture-worker',b'uid'):
            self.assertNotIn(omitted,data)

    def test_every_pin_and_setting_is_required_before_table_fields(self):
        for field in ('source','context','loss','report'):
            with self.subTest(field=field),self.assertRaises(ValueError):
                self.render(**{'expected_'+field+'_sha256':'0'*64})
        with self.assertRaises(ValueError):self.render(peer='other-peer')

    def test_repinned_incomplete_case_rejects(self):
        document=json.loads(self.report);document['finding_connections'].pop()
        raw=table.case.quality._canonical(document)
        with self.assertRaises(ValueError):
            table.render_table(*self.f.inputs,raw,**(self.settings|dict(expected_report_sha256=table.case.quality._digest(raw))))

    def test_no_findings_is_header_only_without_invented_safe_row(self):
        settings=self.f.settings|dict(min_resets=10)
        raw=table.case.quality._canonical(self.f.review(min_resets=10))
        data,checked=table.render_table(*self.f.inputs,raw,
            expected_report_sha256=table.case.quality._digest(raw),**settings)
        self.assertEqual(data.decode(),','.join(table.FIELDS)+'\n');self.assertEqual(checked['finding_count'],0)

    def test_text_table_replays_pinned_gzip_and_keeps_original_line_references(self):
        source=gzip.compress((ROOT/'examples/connections.log').read_bytes(),mtime=0)
        inputs=(source,*self.f.inputs[1:])
        digest=table.case.quality._digest
        settings=dict(self.f.settings,expected_source_sha256=digest(source))
        report=table.case.quality._canonical(table.text_case.review_text_case(*inputs,**settings))
        settings.update(expected_report_sha256=digest(report),source_format='zeek-text')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); paths=[]
            for i,raw in enumerate((*inputs,report)):
                path=root/str(i);path.write_bytes(raw);paths.append(str(path))
            common=[flag for k,v in settings.items() for flag in ('--'+k.replace('_','-'),str(v))]
            output=root/'table.csv'
            with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                self.assertEqual(table.main(['create',*paths,*common,'--output',str(output)]),0)
            original=output.read_bytes()
            rows=list(csv.DictReader(io.StringIO(original.decode())))
            self.assertEqual([(r['connection_line'],r['original_zeek_line']) for r in rows],
                [('1','9'),('3','11'),('5','13')])
            self.assertEqual([r['application_state'] for r in rows],['supplied','supplied','missing'])
            verify=['verify',*paths,*common,'--table',str(output),'--expected-table-sha256',digest(original)]
            with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                self.assertEqual(table.main(verify),0)
                output.write_bytes(original.replace(b',13\n',b',14\n'))
                self.assertEqual(table.main([*verify[:-1],digest(output.read_bytes())]),2)
                output.write_bytes(original)
                truncated=source[:-1]
                Path(paths[0]).write_bytes(truncated)
                verify[verify.index('--expected-source-sha256')+1]=digest(truncated)
                self.assertEqual(table.main(verify),2)
            self.assertEqual(output.read_bytes(),original)

    def test_table_replay_rejects_repinned_edits_and_preserves_collision(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'table.csv'
            created=table.table_review(*self.f.inputs,self.report,path,**self.settings)
            checked=table.table_review(*self.f.inputs,self.report,path,verify=True,
                expected_table_sha256=created['table_sha256'],**self.settings)
            self.assertEqual(checked['row_count'],3)
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            before=path.read_bytes()
            with self.assertRaises(FileExistsError):table.table_review(*self.f.inputs,self.report,path,**self.settings)
            self.assertEqual(path.read_bytes(),before)
            path.write_bytes(before.replace(b'missing',b'supplied'))
            with self.assertRaises(ValueError):
                table.table_review(*self.f.inputs,self.report,path,verify=True,
                    expected_table_sha256=table.case.quality._digest(path.read_bytes()),**self.settings)

    def test_bound_and_symlink_tables_reject(self):
        with patch.object(table,'MAX_TABLE_BYTES',1),self.assertRaises(ValueError):self.render()
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'table.csv';data,_=self.render();path.write_bytes(data)
            alias=Path(temporary)/'alias';alias.symlink_to(path)
            with self.assertRaises(OSError):
                table.table_review(*self.f.inputs,self.report,alias,verify=True,
                    expected_table_sha256=table.case.quality._digest(data),**self.settings)

    def test_public_cli_and_temporary_demo(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);paths=[]
            for i,data in enumerate([*self.f.inputs,self.report]):
                p=root/str(i);p.write_bytes(data);paths.append(str(p))
            common=[]
            for key,value in self.settings.items():common+=['--'+key.replace('_','-'),str(value)]
            output=root/'table.csv';stdout=io.StringIO()
            with redirect_stdout(stdout):self.assertEqual(table.main(['create',*paths,*common,'--output',str(output)]),0)
            result=json.loads(stdout.getvalue())
            with redirect_stdout(io.StringIO()):
                self.assertEqual(table.main(['verify',*paths,*common,'--table',str(output),
                    '--expected-table-sha256',result['table_sha256']]),0)
            error=io.StringIO()
            with redirect_stderr(error):
                self.assertEqual(table.main(['create',*paths,*common,'--output',str(output)]),2)
            self.assertNotIn(temporary,error.getvalue())
        self.assertEqual(table.exercise()['status'],'tcp_reset_case_table_exercise_passed')


if __name__=='__main__':unittest.main()
