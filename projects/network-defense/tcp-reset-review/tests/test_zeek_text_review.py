"""Saved text/gzip reset review keeps exact original and derived evidence separate."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import zeek_text_review as text_review

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ZeekTextResetTests(unittest.TestCase):
    def setUp(self):
        self.source = (ROOT/'examples/connections.log').read_bytes()
        self.settings = dict(scope='synthetic', min_resets=3, window_seconds=60,
                             expected_input_sha256=digest(self.source))
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def review(self, data=None, **changes):
        selected = self.source if data is None else data
        return text_review.review_text(selected, **(self.settings | dict(expected_input_sha256=digest(selected)) | changes))

    def test_reuses_native_rule_and_links_both_line_spaces(self):
        report = self.review()
        native = report['reset_review']
        expected = text_review.reset.review_bytes((ROOT/'examples/connections.jsonl').read_bytes(), scope='synthetic')
        self.assertEqual(native['parameters'], expected['parameters'])
        self.assertEqual(native['tcp_state_counts'], expected['tcp_state_counts'])
        finding, = native['findings']
        self.assertEqual(finding['connection_count'],3)
        self.assertEqual([x['line'] for x in finding['evidence']],[1,3,5])
        self.assertEqual([x['original_line'] for x in report['original_finding_references']],[9,11,13])
        for item in report['original_finding_references']:
            self.assertEqual(item['original_line_sha256'],digest(self.source.splitlines()[item['original_line']-1]))
        self.assertEqual(report['input_sha256'],digest(self.source))
        self.assertNotEqual(native['input_sha256'],report['input_sha256'])
        self.assertNotIn('ShADadr',json.dumps(report))

    def test_gzip_retains_compressed_pin_and_decompressed_line_references(self):
        compressed = gzip.compress(self.source,mtime=0)
        report = self.review(compressed)
        self.assertEqual(report['compression'],'gzip')
        self.assertEqual(report['input_sha256'],digest(compressed))
        self.assertEqual(report['expanded_bytes'],len(self.source))
        self.assertEqual(report['reset_review'],self.review()['reset_review'])
        self.assertEqual(report['original_finding_references'],self.review()['original_finding_references'])
        for invalid in (compressed[:-5],compressed+b'not-gzip'):
            with self.subTest(data_size=len(invalid)), self.assertRaises((OSError,EOFError,ValueError)):
                self.review(invalid)

    def test_exact_microseconds_survive_importers_float_projection(self):
        rows = self.source.decode().splitlines()
        selected = [rows[8],rows[10],rows[12]]
        def fixture(last):
            values=['253402300000.000001','253402300030.000001',last]
            return ('\n'.join(rows[:8]+[value+'\t'+row.split('\t',1)[1] for row,value in zip(selected,values)]+[rows[-1]])+'\n').encode()
        report=self.review(fixture('253402300060.000001'))
        finding,=report['reset_review']['findings']
        self.assertEqual(finding['first_epoch'],'253402300000.000001')
        self.assertEqual(finding['last_epoch'],'253402300060.000001')
        self.assertEqual(self.review(fixture('253402300060.000002'))['reset_review']['findings'],[])

    def test_original_crlf_and_blank_line_numbers_are_preserved(self):
        source=self.source.replace(b'\n',b'\r\n').replace(b'#fields',b'\r\n#fields')
        report=self.review(source)
        self.assertEqual([x['original_line'] for x in report['original_finding_references']],[10,12,14])
        lines=source.split(b'\n')
        for reference in report['original_finding_references']:
            self.assertEqual(reference['original_line_sha256'],digest(lines[reference['original_line']-1][:-1]))

    def test_column_reordering_uses_declared_timestamp_field(self):
        lines=self.source.decode().splitlines()
        for index in (6,7):
            values=lines[index].split('\t');lines[index]='\t'.join([values[0],*reversed(values[1:])])
        for index in range(8,14):lines[index]='\t'.join(reversed(lines[index].split('\t')))
        report=self.review(('\n'.join(lines)+'\n').encode())
        self.assertEqual(report['reset_review'],self.review()['reset_review'])

    def test_input_and_report_pins_precede_parsing(self):
        report=(text_review._canonical(self.review())+'\n').encode()
        with patch.object(text_review,'import_conn_log',side_effect=AssertionError('no import')):
            with self.assertRaises(ValueError):self.review(expected_input_sha256='0'*64)
            with self.assertRaises(ValueError):text_review.verify_text(self.source,report,
                expected_report_sha256='0'*64, **self.settings)

    def test_complete_report_reproduction_rejects_changed_references_or_settings(self):
        report=self.review()
        received=(text_review._canonical(report)+'\n').encode()
        self.assertEqual(text_review.verify_text(self.source,received,expected_report_sha256=digest(received),
            **self.settings)['finding_count'],1)
        changed=json.loads(received);changed['original_finding_references'][0]['original_line']=1
        changed=(text_review._canonical(changed)+'\n').encode()
        with self.assertRaises(ValueError):text_review.verify_text(self.source,changed,
            expected_report_sha256=digest(changed), **self.settings)
        with self.assertRaises(ValueError):text_review.verify_text(self.source,received,
            expected_report_sha256=digest(received), **(self.settings | dict(min_resets=4)))
        different=self.source.replace(b'#open\t',b'#open\tdifferent-')
        with self.assertRaises(ValueError):text_review.verify_text(different,received,
            expected_report_sha256=digest(received), **(self.settings | dict(expected_input_sha256=digest(different))))

    def test_schema_uid_and_fixed_point_subset_reject_entire_batch(self):
        cases=[self.source.replace(b'port',b'count',1),self.source.replace(b'Cfixture3',b'Cfixture1'),
            self.source.replace(b'1793235600.0',b'1.793235600e9'),self.source.replace(b'1793235600.0',b'1793235600.0000001'),
            self.source.replace(b'#path\tconn',b'#path\tdns'),self.source+b'late-data\n']
        for data in cases:
            with self.subTest(pin=digest(data)),self.assertRaises(ValueError):self.review(data)

    def test_expansion_and_original_row_bounds(self):
        compressed=gzip.compress(b'x'*(text_review.reset.MAX_BYTES+1),mtime=0)
        with self.assertRaises(ValueError):self.review(compressed)
        data=self.source.replace(b'ShADadr',b'x'*(text_review.reset.MAX_LINE_BYTES+1),1)
        with self.assertRaises(ValueError):self.review(data)

    def test_cli_retains_and_verifies_private_report_without_raw_stdout(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'conn.log';source.write_bytes(self.source)
            report=root/'review.json'
            flags=['--scope','synthetic','--min-resets','3','--window-seconds','60',
                   '--expected-input-sha256',digest(self.source)]
            args=['create',str(source),'--output',str(report),*flags]
            stdout,stderr=StringIO(),StringIO()
            with redirect_stdout(stdout),redirect_stderr(stderr):self.assertEqual(text_review.main(args),0)
            self.assertNotIn('Cfixture',stdout.getvalue());self.assertNotIn('198.51.100.20',stdout.getvalue())
            self.assertEqual(report.stat().st_mode&0o777,0o600)
            original=report.read_bytes()
            with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(text_review.main(args),2)
            self.assertEqual(report.read_bytes(),original)
            verify=['verify',str(source),str(report),'--expected-report-sha256',digest(original),*flags]
            with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(text_review.main(verify),0)
            wrong=args.copy();wrong[wrong.index(digest(self.source))]='0'*64
            stdout,stderr=StringIO(),StringIO()
            with redirect_stdout(stdout),redirect_stderr(stderr):self.assertEqual(text_review.main(wrong),2)
            self.assertEqual(stdout.getvalue(),'');self.assertNotIn(str(root),stderr.getvalue())

    def test_complete_offline_demo(self):
        self.assertTrue(text_review.exercise()['changed_original_rejected'])
