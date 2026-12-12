"""File budgets count original expanded bytes before UTF-8/newline decoding."""

from contextlib import redirect_stdout, redirect_stderr
import gzip
from io import StringIO, BytesIO
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from event_normalizer import cli, correlation_cli, evidence_verify, jsonl_source as source

EVENT=b'{"timestamp":"2026-12-12T00:00:00Z","event_type":"flow"}\n'


class InputBudgetTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);self.input=self.root/'events';self.output=self.root/'output'

    def invoke(self, main, args):
        out,error=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(error):status=main(args)
        self.assertNotIn('Traceback',error.getvalue())
        return status,out.getvalue(),error.getvalue()

    def test_exact_utf8_crlf_budget_and_one_byte_short_for_plain_and_gzip(self):
        data=EVENT[:-2]+',"fixture":"é"}\r\n'.encode()
        for original in (data,gzip.compress(data,mtime=0)):
            self.input.write_bytes(original)
            with source.open_jsonl(self.input,max_bytes=len(data)) as stream:
                self.assertEqual(stream.read(),data.decode().replace('\r\n','\n'))
            with self.assertRaises(source.JsonlSourceError):
                with source.open_jsonl(self.input,max_bytes=len(data)-1) as stream:stream.read()

    def test_zero_and_invalid_api_budgets_reject_before_open(self):
        for limit in (0,-1,True,1.5,'100',source.MAX_INPUT_BYTES+1):
            with self.subTest(limit=limit),self.assertRaises(ValueError):
                with source.open_jsonl(self.root/'missing',max_bytes=limit):pass

    def test_normalization_failure_preserves_prior_output_or_creates_nothing(self):
        for data in (EVENT*2,gzip.compress(EVENT*2,mtime=0)):
            self.input.write_bytes(data);self.output.write_bytes(b'keep')
            args=[str(self.input),'--output',str(self.output),'--max-input-bytes',str(len(EVENT))]
            status,out,error=self.invoke(cli.main,args)
            self.assertEqual((status,out),(2,''));self.assertIn('expanded-byte budget',error)
            self.assertEqual(self.output.read_bytes(),b'keep');self.assertFalse(list(self.root.glob('.normalize-*')))
            self.output.unlink()
            self.assertEqual(self.invoke(cli.main,args)[0],2);self.assertFalse(self.output.exists())

    def test_all_file_commands_accept_boundary_and_reject_smaller_selection(self):
        report=self.root/'report.json'
        report.write_text(json.dumps(correlation_cli.correlate_jsonl(StringIO(EVENT.decode()),include_evidence=True)))
        self.input.write_bytes(gzip.compress(EVENT,mtime=0))
        for main,args in ((cli.main,[str(self.input)]),
                (correlation_cli.main,[str(self.input),'--include-evidence']),
                (evidence_verify.main,[str(self.input),str(report)])):
            self.assertEqual(self.invoke(main,args+['--max-input-bytes',str(len(EVENT))])[0],0)
            status,out,_=self.invoke(main,args+['--max-input-bytes',str(len(EVENT)-1)])
            self.assertEqual((status,out),(2,''))

    def test_concatenated_members_share_one_budget(self):
        self.input.write_bytes(gzip.compress(EVENT,mtime=0)+gzip.compress(EVENT,mtime=0))
        with self.assertRaises(source.JsonlSourceError):
            with source.open_jsonl(self.input,max_bytes=len(EVENT)) as stream:stream.read()
        with source.open_jsonl(self.input,max_bytes=2*len(EVENT)) as stream:self.assertEqual(stream.read(),(EVENT*2).decode())

    def test_exact_budget_still_checks_gzip_footer(self):
        self.input.write_bytes(gzip.compress(EVENT,mtime=0)[:-1])
        status,out,error=self.invoke(correlation_cli.main,[str(self.input),'--max-input-bytes',str(len(EVENT))])
        self.assertEqual((status,out),(2,''));self.assertIn('invalid or incomplete gzip',error)

    def test_default_rejects_many_bounded_blank_lines_without_events(self):
        data=(b' '*1023+b'\n')*(source.DEFAULT_INPUT_BYTES//1024+1)
        self.input.write_bytes(gzip.compress(data,mtime=0))
        status,out,error=self.invoke(correlation_cli.main,[str(self.input)])
        self.assertEqual((status,out),(2,''));self.assertIn('expanded-byte budget',error)

    def test_reader_requests_only_remaining_budget_plus_one(self):
        class Observed(BytesIO):
            def read(self,size=-1):
                if not 0<=size<=4:raise AssertionError('unbounded underlying read')
                return super().read(size)
        with self.assertRaises(source.JsonlSourceError):source._Budgeted(Observed(b'12345'),3).read()


if __name__=='__main__':unittest.main()
