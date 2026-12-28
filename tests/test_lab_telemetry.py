"""Root saved-file commands reuse exact project reports without shell or sensor execution."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from lab.__main__ import ROOT, main
from lab import telemetry

FIXTURES = ROOT/'projects/detection-engineering/event-normalizer/tests/fixtures'


def digest(raw): return hashlib.sha256(raw).hexdigest()


class LabTelemetryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def inputs(self, kind='jsonl', compressed=False):
        raw = (FIXTURES/('repeated_attempts.jsonl' if kind == 'jsonl' else 'repeated_attempts.log')).read_bytes()
        if compressed: raw = gzip.compress(raw, mtime=0)
        source = self.root/'saved-input'; source.unlink(missing_ok=True); source.write_bytes(raw)
        return source, raw

    def command(self, operation, source, raw, kind, report, **changes):
        args = ['telemetry',operation,str(source),'--input-format',kind,'--scope',changes.get('scope','synthetic'),
                '--expected-input-sha256',changes.get('input_pin',digest(raw))]
        if operation == 'create': args += ['--output',str(report)]
        else: args += [str(report),'--expected-report-sha256',changes.get('report_pin',digest(report.read_bytes()))]
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_actual_create_verify_matches_project_bytes_for_both_plain_and_gzip_profiles(self):
        for kind in ('jsonl','zeek-text'):
            for compressed in (False,True):
                with self.subTest(kind=kind,compressed=compressed):
                    source,raw = self.inputs(kind,compressed); report=self.root/f'{kind}-{compressed}.json'
                    code,out,err=self.command('create',source,raw,kind,report)
                    self.assertEqual((code,err),(0,'')); summary=json.loads(out)
                    self.assertEqual((summary['events_read'],summary['finding_count']),(4,1))
                    self.assertFalse(summary['source_authenticated']); self.assertFalse(summary['sensor_execution_verified'])
                    self.assertEqual(report.stat().st_mode & 0o777,0o600)
                    adapter=telemetry._adapter(kind)
                    value=adapter.build_review(raw,scope='synthetic',**({'expected_input_sha256':digest(raw)} if kind=='jsonl' else {}))
                    expected=((adapter._canonical(value)+'\n').encode() if kind=='jsonl' else
                              (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
                    self.assertEqual(report.read_bytes(),expected)
                    self.assertEqual(summary['report_sha256'],digest(expected))
                    self.assertEqual(self.command('verify',source,raw,kind,report)[0],0)
                    self.assertEqual(report.read_bytes(),expected); self.assertEqual(source.read_bytes(),raw)
                    for private in ('192.0.2.',str(self.root),'saved-input'):
                        self.assertNotIn(private,out)

    def test_independent_pins_precede_engine_parse_and_replay(self):
        for kind in ('jsonl','zeek-text'):
            source,raw=self.inputs(kind); report=self.root/(kind+'.json')
            self.assertEqual(self.command('create',source,raw,kind,report)[0],0)
            adapter=telemetry._adapter(kind)
            with patch.object(adapter,'build_review',side_effect=AssertionError('must not parse')):
                self.assertEqual(self.command('create',source,raw,kind,self.root/'new',input_pin='0'*64)[0],2)
            with patch.object(adapter,'verify_review',side_effect=AssertionError('must not replay')):
                self.assertEqual(self.command('verify',source,raw,kind,report,report_pin='0'*64)[0],2)
                self.assertEqual(self.command('verify',source,raw,kind,report,input_pin='0'*64)[0],2)

    def test_repinned_report_omissions_wrong_format_scope_and_repacked_original_reject(self):
        for kind in ('jsonl','zeek-text'):
            source,raw=self.inputs(kind,True); report=self.root/(kind+'.json')
            self.assertEqual(self.command('create',source,raw,kind,report)[0],0)
            saved=report.read_bytes(); value=json.loads(saved)
            value['correlation']['findings'][0]['evidence'].pop()
            report.write_bytes(json.dumps(value).encode())
            self.assertEqual(self.command('verify',source,raw,kind,report)[0],2)
            report.write_bytes(saved)
            self.assertEqual(self.command('verify',source,raw,kind,report,scope='owned')[0],2)
            other='zeek-text' if kind=='jsonl' else 'jsonl'
            self.assertEqual(self.command('verify',source,raw,other,report)[0],2)
            changed=gzip.compress(gzip.decompress(raw),mtime=1); source.write_bytes(changed)
            self.assertEqual(self.command('verify',source,changed,kind,report)[0],2)
            self.assertEqual(report.read_bytes(),saved)

    def test_malformed_tail_existing_outputs_and_symlinks_preserve_prior_files(self):
        for kind in ('jsonl','zeek-text'):
            source,raw=self.inputs(kind); report=self.root/(kind+'.json')
            self.assertEqual(self.command('create',source,raw,kind,report)[0],0); saved=report.read_bytes()
            code,out,err=self.command('create',source,raw,kind,report)
            self.assertEqual(code,2); self.assertEqual(out,''); self.assertNotIn(str(self.root),err)
            bad=raw+b'not a valid record\n'; source.write_bytes(bad)
            self.assertEqual(self.command('create',source,bad,kind,report)[0],2)
            self.assertEqual(report.read_bytes(),saved)
            self.assertEqual(self.command('create',source,bad,kind,self.root/'absent')[0],2)
            self.assertFalse((self.root/'absent').exists())
            source.unlink(); real=self.root/'real'; real.write_bytes(raw); source.symlink_to(real)
            self.assertEqual(self.command('create',source,raw,kind,self.root/'absent')[0],2)
            self.assertFalse((self.root/'absent').exists())

    def test_truncated_gzip_and_input_bound_do_not_publish(self):
        source,raw=self.inputs('jsonl',True); source.write_bytes(raw[:-1])
        output=self.root/'out'
        self.assertEqual(self.command('create',source,raw[:-1],'jsonl',output)[0],2)
        with patch.object(telemetry,'LIMIT',1):
            self.assertEqual(self.command('create',source,raw[:-1],'jsonl',output)[0],2)
        self.assertFalse(output.exists())

    def test_fresh_no_site_process_uses_callers_paths_from_another_directory(self):
        source,raw=self.inputs(); renamed=self.root/'$(not-a-command) input.jsonl'; source.rename(renamed)
        report=self.root/'private review.json'
        args=[sys.executable,'-S',str(ROOT/'lab/__main__.py'),'telemetry','create',renamed.name,
            '--input-format','jsonl','--scope','synthetic','--expected-input-sha256',digest(raw),
            '--output',report.name]
        result=subprocess.run(args,cwd=self.root,capture_output=True,text=True,timeout=10)
        self.assertEqual((result.returncode,result.stderr),(0,''))
        self.assertEqual(json.loads(result.stdout)['events_read'],4)
        self.assertEqual(set(p.name for p in self.root.iterdir()),{renamed.name,report.name})

    def trace_command(self, source, raw, kind, report, line, output, **changes):
        args = ['telemetry','trace',str(source),str(report),'--input-format',kind,
                '--scope','synthetic','--expected-input-sha256',changes.get('input_pin',digest(raw)),
                '--expected-report-sha256',changes.get('report_pin',digest(report.read_bytes())),
                '--line',str(line),'--output',str(output)]
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(args)
        return code,out.getvalue(),err.getvalue()

    def test_trace_both_formats_plain_gzip_and_exact_project_parity(self):
        for kind in ('jsonl','zeek-text'):
            for compressed in (False,True):
                with self.subTest(kind=kind,compressed=compressed):
                    source,raw=self.inputs(kind,compressed); report=self.root/f'{kind}-{compressed}.json'
                    self.assertEqual(self.command('create',source,raw,kind,report)[0],0)
                    original=gzip.decompress(raw) if compressed else raw
                    line=1 if kind=='jsonl' else 8; output=self.root/f'{kind}-{compressed}.line'
                    code,out,err=self.trace_command(source,raw,kind,report,line,output)
                    self.assertEqual((code,err),(0,'')); receipt=json.loads(out)
                    expected=original.split(b'\n')[line-1]+b'\n'
                    self.assertEqual(output.read_bytes(),expected)
                    self.assertEqual(output.stat().st_mode & 0o777,0o600)
                    project_row,_=telemetry._adapter(kind).trace_review_line(raw,report.read_bytes(),
                        original_line=line,scope='synthetic',expected_input_sha256=digest(raw),
                        expected_report_sha256=digest(report.read_bytes()))
                    self.assertEqual(project_row,expected)
                    self.assertEqual(receipt['status'],'telemetry_finding_line_traced')
                    self.assertEqual(receipt['line_sha256'],digest(expected))
                    self.assertEqual(receipt['line_number'],line)
                    self.assertFalse(receipt['source_authenticated']); self.assertFalse(receipt['sensor_execution_verified'])
                    for private in ('192.0.2.',str(self.root),'saved-input'): self.assertNotIn(private,out)
                    self.assertEqual(source.read_bytes(),raw)
                    self.assertEqual(self.trace_command(source,raw,kind,report,line,output)[0],2)
                    self.assertEqual(output.read_bytes(),expected)

    def test_trace_replays_entire_report_before_output_and_rejects_uncited_lines(self):
        for kind in ('jsonl','zeek-text'):
            source,raw=self.inputs(kind); report=self.root/(kind+'.json'); output=self.root/(kind+'.line')
            self.assertEqual(self.command('create',source,raw,kind,report)[0],0)
            line=1 if kind=='jsonl' else 8
            for changes in ({'input_pin':'0'*64},{'report_pin':'0'*64}):
                with patch.object(telemetry._adapter(kind),'trace_review_line',side_effect=AssertionError('must not replay')):
                    self.assertEqual(self.trace_command(source,raw,kind,report,line,output,**changes)[0],2)
            for uncited in (0,999,7 if kind=='zeek-text' else 5):
                code,out,err=self.trace_command(source,raw,kind,report,uncited,output)
                self.assertEqual((code,out),(2,'')); self.assertNotIn(str(self.root),err)
                self.assertFalse(output.exists())
            saved=report.read_bytes(); value=json.loads(saved)
            value['correlation']['findings'][0]['evidence'].pop()
            report.write_bytes(json.dumps(value).encode())
            self.assertEqual(self.trace_command(source,raw,kind,report,line,output)[0],2)
            self.assertFalse(output.exists()); report.write_bytes(saved)
            output.symlink_to(source)
            self.assertEqual(self.trace_command(source,raw,kind,report,line,output)[0],2)
            self.assertEqual(source.read_bytes(),raw)

    def test_trace_in_fresh_no_site_process_from_another_directory(self):
        source,raw=self.inputs('zeek-text',True); report=self.root/'private report.json'
        self.assertEqual(self.command('create',source,raw,'zeek-text',report)[0],0)
        output=self.root/'$(not-a-command) line.tsv'
        args=[sys.executable,'-S',str(ROOT/'lab/__main__.py'),'telemetry','trace',source.name,
            report.name,'--input-format','zeek-text','--scope','synthetic',
            '--expected-input-sha256',digest(raw),'--expected-report-sha256',digest(report.read_bytes()),
            '--line','8','--output',output.name]
        result=subprocess.run(args,cwd=self.root,capture_output=True,text=True,timeout=10)
        self.assertEqual((result.returncode,result.stderr),(0,''))
        self.assertEqual(json.loads(result.stdout)['line_number'],8)
        self.assertEqual(output.read_bytes(),gzip.decompress(raw).split(b'\n')[7]+b'\n')
        self.assertEqual(set(p.name for p in self.root.iterdir()),{source.name,report.name,output.name})

    def references(self, source, raw, kind, report, output):
        args=['telemetry','references',str(source),str(report),'--input-format',kind,
            '--scope','synthetic','--expected-input-sha256',digest(raw),
            '--expected-report-sha256',digest(report.read_bytes()),'--output',str(output)]
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code=main(args)
        return code,out.getvalue(),err.getvalue()

    def test_reference_listing_selects_exact_traceable_lines_in_both_formats(self):
        for kind in ('jsonl','zeek-text'):
            for compressed in (False,True):
                source,raw=self.inputs(kind,compressed); report=self.root/f'{kind}-{compressed}.json'
                output=self.root/f'{kind}-{compressed}.refs'
                self.assertEqual(self.command('create',source,raw,kind,report)[0],0)
                saved=report.read_bytes()
                code,out,err=self.references(source,raw,kind,report,output)
                self.assertEqual((code,err),(0,'')); receipt=json.loads(out)
                listing=json.loads(output.read_bytes())
                self.assertEqual(receipt['reference_count'],4)
                self.assertEqual(receipt['output_sha256'],digest(output.read_bytes()))
                self.assertEqual(output.stat().st_mode & 0o777,0o600)
                self.assertEqual([r['original_line'] for r in listing['references']],
                                 list(range(1,5)) if kind=='jsonl' else list(range(8,12)))
                self.assertEqual([r['event_position'] for r in listing['references']],list(range(1,5)))
                self.assertEqual([r['finding_index'] for r in listing['references']],[1]*4)
                for row in listing['references']:
                    line=self.root/f'{kind}-{compressed}-{row["reference_index"]}.line'
                    self.assertEqual(self.trace_command(source,raw,kind,report,row['original_line'],line)[0],0)
                for private in ('192.0.2.',str(self.root),'saved-input'):
                    self.assertNotIn(private,out+output.read_text())
                self.assertEqual(self.references(source,raw,kind,report,output)[0],2)
                self.assertEqual((source.read_bytes(),report.read_bytes()),(raw,saved))

    def test_reference_listing_rejects_repinned_omissions_and_preserves_symlinks(self):
        for kind in ('jsonl','zeek-text'):
            source,raw=self.inputs(kind); report=self.root/(kind+'.json'); output=self.root/(kind+'.refs')
            self.assertEqual(self.command('create',source,raw,kind,report)[0],0)
            saved=report.read_bytes(); value=json.loads(saved)
            value['correlation']['findings'][0]['evidence'].pop()
            report.write_bytes(json.dumps(value).encode())
            code,out,err=self.references(source,raw,kind,report,output)
            self.assertEqual((code,out),(2,'')); self.assertFalse(output.exists())
            self.assertNotIn(str(self.root),err); report.write_bytes(saved)
            output.symlink_to(source)
            self.assertEqual(self.references(source,raw,kind,report,output)[0],2)
            self.assertEqual(source.read_bytes(),raw)

    def test_help_and_invalid_choices_do_not_load_adapters(self):
        with patch.object(telemetry,'_adapter',side_effect=AssertionError('must not import')):
            for args,expected in [(['telemetry','--help'],0),
                    (['telemetry','create','x','--input-format','python','--scope','owned',
                      '--expected-input-sha256','0'*64,'--output','out'],2)]:
                with redirect_stdout(StringIO()),redirect_stderr(StringIO()),self.assertRaises(SystemExit) as result:
                    main(args)
                self.assertEqual(result.exception.code,expected)


if __name__=='__main__': unittest.main()
