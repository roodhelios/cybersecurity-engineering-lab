"""Both supported parser families receive real complete-file measurement coverage."""

from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from event_normalizer import file_benchmark as benchmark
from event_normalizer.normalizer import normalize_event
from event_normalizer.jsonl_source import DEFAULT_INPUT_BYTES


@unittest.skipUnless(os.name=='posix' and sys.platform in ('linux','darwin'),
                     'native file benchmark requires Linux or macOS')
class SuricataBenchmarkTests(unittest.TestCase):
    def test_nested_alert_fixture_is_deterministic_and_inert(self):
        event=benchmark.synthetic_suricata_event(3)
        self.assertEqual(event,benchmark.synthetic_suricata_event(3))
        self.assertEqual(event['event_type'],'alert')
        self.assertTrue(event['src_ip'].startswith('192.0.2.'))
        self.assertTrue(event['dest_ip'].startswith('198.51.100.'))
        normalized=normalize_event(event)
        self.assertEqual(normalized.source,'suricata')
        self.assertEqual(normalized.severity,1)
        self.assertEqual(normalized.raw['alert']['metadata']['tags'],['synthetic','measurement-only'])
        for index in (-1,True,100000,1.5):
            with self.subTest(index=index),self.assertRaises(ValueError):benchmark.synthetic_suricata_event(index)

    def test_default_zeek_fixture_bytes_remain_unchanged(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);a=root/'a';b=root/'b';a.mkdir();b.mkdir()
            left=benchmark._fixtures(a,10,DEFAULT_INPUT_BYTES)
            right=benchmark._fixtures(b,10,DEFAULT_INPUT_BYTES,'zeek')
            for encoding in ('plain','gzip'):
                self.assertEqual(left['paths'][encoding].read_bytes(),right['paths'][encoding].read_bytes())
            self.assertEqual(left['expected_sha256'],right['expected_sha256'])

    def test_native_suricata_children_have_complete_output_parity(self):
        result=benchmark.benchmark_files(events=12,rounds=2,workload='suricata')
        self.assertEqual(result['workload'],'synthetic_suricata_complete_file_normalization')
        self.assertEqual(len(result['samples']),4)
        self.assertEqual(len({x['output_sha256'] for x in result['samples']}),1)
        self.assertTrue(all(x['output_events']==12 for x in result['samples']))
        self.assertTrue(all(x['wall_seconds']>0 for x in result['samples']))

    def test_unknown_workload_rejects_before_generating_or_launching(self):
        with patch.object(benchmark,'_fixtures',side_effect=AssertionError('must not generate')):
            for value in ('../other','unknown',True,None):
                with self.subTest(value=value),self.assertRaises(ValueError):
                    benchmark.benchmark_files(events=1,rounds=1,workload=value)

    def test_selected_suricata_bytes_enforce_the_same_expanded_budget(self):
        with patch.object(benchmark,'_sample',side_effect=AssertionError('must not launch')):
            with self.assertRaises(ValueError):benchmark.benchmark_files(events=1,rounds=1,
                workload='suricata',max_input_bytes=1)

    def test_actual_cli_selects_workload_and_preserves_previous_report_on_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'costs.json'
            self.assertEqual(benchmark.main(['--workload','suricata','--events','4','--rounds','1',
                '--output',str(path)]),0)
            before=path.read_bytes()
            self.assertEqual(json.loads(before)['workload'],'synthetic_suricata_complete_file_normalization')
            with redirect_stderr(StringIO()):
                self.assertEqual(benchmark.main(['--workload','suricata','--max-input-bytes','1',
                    '--output',str(path)]),2)
            self.assertEqual(path.read_bytes(),before)


if __name__=='__main__':unittest.main()
