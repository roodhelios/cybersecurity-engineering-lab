"""Native child/file checks and explicit failure injections for local measurements."""

from contextlib import redirect_stderr
import gzip
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'src'))
from event_normalizer import file_benchmark as benchmark
from event_normalizer.file_benchmark_worker import measure
from event_normalizer.jsonl_source import DEFAULT_INPUT_BYTES


@unittest.skipUnless(os.name=='posix' and sys.platform in ('linux','darwin'),
                     'native file benchmark requires Linux or macOS')
class FileBenchmarkTests(unittest.TestCase):
    def test_fixture_bytes_are_repeatable_and_use_documentation_addresses(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); left=root/'left';right=root/'right';left.mkdir();right.mkdir()
            a=benchmark._fixtures(left,4,DEFAULT_INPUT_BYTES)
            b=benchmark._fixtures(right,4,DEFAULT_INPUT_BYTES)
            for encoding in ('plain','gzip'):
                self.assertEqual(a['paths'][encoding].read_bytes(),b['paths'][encoding].read_bytes())
                self.assertEqual(a['paths'][encoding].stat().st_mode&0o777,0o600)
            raw=a['paths']['plain'].read_bytes()
            self.assertEqual(gzip.decompress(a['paths']['gzip'].read_bytes()),raw)
            self.assertEqual(a['expanded_bytes'],len(raw))
            self.assertEqual(a['source_sha256'],hashlib.sha256(raw).hexdigest())
            for row in map(json.loads,raw.splitlines()):
                self.assertTrue(row['id.orig_h'].startswith('192.0.2.'))
                self.assertTrue(row['id.resp_h'].startswith('198.51.100.'))

    def test_native_children_normalize_both_formats_with_full_byte_parity(self):
        # Does not inject timing values or resource measurements.
        result=benchmark.benchmark_files(events=20,rounds=2)
        self.assertEqual([s['encoding'] for s in result['samples']],['plain','gzip','gzip','plain'])
        self.assertEqual(len({s['output_sha256'] for s in result['samples']}),1)
        self.assertEqual(result['normalized_output_sha256'],result['samples'][0]['output_sha256'])
        self.assertFalse(result['temporary_workload_artifacts_retained'])
        for sample in result['samples']:
            self.assertEqual(sample['output_events'],20)
            self.assertGreater(sample['wall_seconds'],0)
            self.assertGreater(sample['peak_rss_bytes'],0)
        self.assertIn('not incremental memory',' '.join(result['limitations']))
        self.assertIn('uncontrolled',' '.join(result['limitations']))

    def test_invalid_bounds_and_platform_reject_before_work(self):
        with patch.object(benchmark,'_fixtures',side_effect=AssertionError('must not generate')):
            for kwargs in ({'events':0},{'events':True},{'events':100001},{'rounds':0},
                    {'rounds':11},{'max_input_bytes':False},{'max_input_bytes':benchmark.MAX_BYTES+1}):
                with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):benchmark.benchmark_files(**kwargs)
            with patch.object(benchmark.sys,'platform','unsupported'):
                with self.assertRaises(ValueError):benchmark.benchmark_files(events=1,rounds=1)

    def test_expanded_budget_includes_all_generated_bytes_before_children(self):
        with patch.object(benchmark,'_sample',side_effect=AssertionError('must not launch')):
            with self.assertRaises(ValueError):benchmark.benchmark_files(events=1,rounds=1,max_input_bytes=1)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); a=root/'a';b=root/'b';a.mkdir();b.mkdir()
            fixture=benchmark._fixtures(a,1,DEFAULT_INPUT_BYTES)
            exact=benchmark._fixtures(b,1,fixture['expanded_bytes'])
            self.assertEqual(exact['source_sha256'],fixture['source_sha256'])

    def test_failed_or_corrupt_child_summary_cannot_be_reported_as_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); fixture=benchmark._fixtures(root,2,DEFAULT_INPUT_BYTES)
            output=root/'normalized'; output.write_bytes(b'wrong')
            good=dict(wall_seconds=1.0,cpu_seconds=0.5,peak_rss_bytes=1,
                output_events=2,output_bytes=fixture['expected_bytes'],output_sha256=fixture['expected_sha256'])
            invalid=[{},good|{'wall_seconds':0},good|{'cpu_seconds':float('nan')},
                good|{'peak_rss_bytes':True},good|{'output_events':True},
                good|{'output_bytes':1},good|{'output_sha256':'0'*64},good]
            for value in invalid:
                child=SimpleNamespace(returncode=0,stderr='',stdout=json.dumps(value))
                with self.subTest(fields=list(value)),patch.object(benchmark.subprocess,'run',return_value=child):
                    with self.assertRaises(ValueError):
                        benchmark._sample(fixture['paths']['plain'],output,2,DEFAULT_INPUT_BYTES,fixture)
            for child in (SimpleNamespace(returncode=2,stderr='',stdout='{}'),
                    SimpleNamespace(returncode=0,stderr='synthetic error',stdout='{}')):
                with patch.object(benchmark.subprocess,'run',return_value=child),self.assertRaises(ValueError):
                    benchmark._sample(fixture['paths']['plain'],output,2,DEFAULT_INPUT_BYTES,fixture)

    def test_child_timeout_propagates_and_temporary_directory_is_removed(self):
        temporary=tempfile.TemporaryDirectory(); path=Path(temporary.name)
        with patch.object(benchmark.tempfile,'TemporaryDirectory',return_value=temporary), \
                patch.object(benchmark.subprocess,'run',side_effect=subprocess.TimeoutExpired('synthetic',60)):
            with self.assertRaises(subprocess.TimeoutExpired):benchmark.benchmark_files(events=1,rounds=1)
        self.assertFalse(path.exists())

    def test_real_worker_rejects_malformed_tail_and_corrupt_gzip_preserving_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); fixture=benchmark._fixtures(root,2,DEFAULT_INPUT_BYTES)
            output=root/'normalized';output.write_bytes(b'prior complete output')
            fixture['paths']['plain'].write_bytes(fixture['paths']['plain'].read_bytes()+b'not-json\n')
            bad=bytearray(fixture['paths']['gzip'].read_bytes());bad[-8]^=1
            fixture['paths']['gzip'].write_bytes(bad)
            for source in fixture['paths'].values():
                with self.assertRaises(ValueError):measure(source,output,2,DEFAULT_INPUT_BYTES)
                self.assertEqual(output.read_bytes(),b'prior complete output')

    def test_worker_fails_if_expected_count_differs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);fixture=benchmark._fixtures(root,2,DEFAULT_INPUT_BYTES)
            with self.assertRaises(ValueError):measure(fixture['paths']['plain'],root/'out',3,DEFAULT_INPUT_BYTES)

    def test_cli_retains_actual_report_privately_and_preserves_it_on_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);output=root/'report.json'
            self.assertEqual(benchmark.main(['--events','3','--rounds','1','--output',str(output)]),0)
            original=output.read_bytes();value=json.loads(original)
            self.assertEqual(value['events_per_sample'],3)
            self.assertEqual(output.stat().st_mode&0o777,0o600)
            with redirect_stderr(StringIO()) as err:
                self.assertEqual(benchmark.main(['--events','0','--output',str(output)]),2)
            self.assertEqual(output.read_bytes(),original)
            self.assertNotIn(str(root),err.getvalue())
            alias=root/'alias';alias.symlink_to(output)
            with redirect_stderr(StringIO()):
                self.assertEqual(benchmark.main(['--events','1','--rounds','1','--output',str(alias)]),2)
            self.assertTrue(alias.is_symlink());self.assertEqual(output.read_bytes(),original)


if __name__=='__main__':unittest.main()
