"""Compare complete plain/gzip normalization of generated local security events."""

import argparse
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import zlib

from .benchmark import _validate_size, synthetic_zeek_event
from .cli import _file_output
from .jsonl_source import DEFAULT_INPUT_BYTES
from .normalizer import normalize_event

MAX_EVENTS = 100_000
MAX_ROUNDS = 10
MAX_BYTES = 64 * 1024 * 1024


def synthetic_suricata_event(index):
    """Build an inert nested EVE alert with documentation addresses."""
    if type(index) is not int or not 0 <= index < MAX_EVENTS:
        raise ValueError('bounded non-negative fixture index required')
    timestamp = datetime(2026,9,15,tzinfo=timezone.utc) + timedelta(milliseconds=index)
    return dict(timestamp=timestamp.isoformat().replace('+00:00','Z'), event_type='alert',
        flow_id=index+1, src_ip=f'192.0.2.{index%250+1}', src_port=49152+index%16000,
        dest_ip=f'198.51.100.{index%250+1}', dest_port=(22,53,80,443)[index%4], proto='TCP',
        alert=dict(action='allowed', signature_id=1000000+index%4, rev=1,
            signature='Synthetic measurement fixture', category='Synthetic local traffic',
            severity=1+index%3, metadata=dict(tags=['synthetic','measurement-only'])))


WORKLOADS = {'zeek': synthetic_zeek_event, 'suricata': synthetic_suricata_event}


def _workload(value):
    if type(value) is not str or value not in WORKLOADS:
        raise ValueError('select a fixed zeek or suricata workload')
    return WORKLOADS[value]


def _digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while block := stream.read(65536):
            digest.update(block)
    return digest.hexdigest()


def _fixtures(directory, events, byte_limit, workload='zeek'):
    generate = _workload(workload)
    plain = directory/'events.jsonl'; compressed = directory/'events.gz'
    expected = hashlib.sha256(); expanded = output_bytes = 0
    with plain.open('xb') as source, compressed.open('xb') as packed:
        os.fchmod(source.fileno(), 0o600); os.fchmod(packed.fileno(), 0o600)
        with gzip.GzipFile(filename='', fileobj=packed, mode='wb', mtime=0, compresslevel=6) as zipped:
            for index in range(events):
                event = generate(index)
                line = (json.dumps(event, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()
                expanded += len(line)
                if expanded > byte_limit:
                    raise ValueError('generated workload exceeds selected expanded-byte budget')
                source.write(line); zipped.write(line)
                # Shared normalizer reference is a consistency check, not independent accuracy evidence.
                normalized = (json.dumps(normalize_event(event).to_dict(), sort_keys=True,
                    separators=(',', ':'), allow_nan=False)+'\n').encode()
                expected.update(normalized); output_bytes += len(normalized)
    return dict(paths={'plain':plain, 'gzip':compressed}, expanded_bytes=expanded,
                source_sha256=_digest(plain), gzip_sha256=_digest(compressed),
                gzip_bytes=compressed.stat().st_size, expected_sha256=expected.hexdigest(),
                expected_bytes=output_bytes)


def _sample(source, output, events, byte_limit, expected):
    child = subprocess.run([sys.executable, '-m', 'event_normalizer.file_benchmark_worker',
        str(source), str(output), str(events), str(byte_limit)], capture_output=True,
        text=True, timeout=60,
        env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1])))
    if child.returncode or child.stderr or len(child.stdout) > 4096:
        raise ValueError('benchmark child did not complete cleanly')
    result = json.loads(child.stdout)
    fields = {'wall_seconds','cpu_seconds','peak_rss_bytes','output_sha256','output_bytes','output_events'}
    if type(result) is not dict or set(result) != fields:
        raise ValueError('complete worker measurement required')
    for field in ('wall_seconds','cpu_seconds'):
        value = result[field]
        if type(value) not in (int,float) or not math.isfinite(value) or value < 0:
            raise ValueError('finite worker timing required')
    if result['wall_seconds'] <= 0 or type(result['peak_rss_bytes']) is not int or result['peak_rss_bytes'] <= 0:
        raise ValueError('positive wall time and process peak required')
    if (type(result['output_events']) is not int or result['output_events'] != events or
            type(result['output_bytes']) is not int or result['output_bytes'] != expected['expected_bytes'] or
            result['output_sha256'] != expected['expected_sha256']):
        raise ValueError('worker output differs from full shared-normalizer reference')
    # Do not trust child summary alone: check the complete retained result in the parent too.
    if output.stat().st_size != result['output_bytes'] or _digest(output) != result['output_sha256']:
        raise ValueError('retained worker output mismatch')
    output.unlink()
    return result


def benchmark_files(*, events=50_000, rounds=3, max_input_bytes=DEFAULT_INPUT_BYTES, workload='zeek'):
    _validate_size(events, 'events', MAX_EVENTS)
    _validate_size(rounds, 'rounds', MAX_ROUNDS)
    _validate_size(max_input_bytes, 'max_input_bytes', MAX_BYTES)
    _workload(workload)
    if os.name != 'posix' or sys.platform not in ('linux','darwin'):
        raise ValueError('file benchmark requires Linux or macOS process peak accounting')
    samples = []
    with tempfile.TemporaryDirectory(prefix='security-file-benchmark-') as temporary:
        directory = Path(temporary)
        fixture = _fixtures(directory, events, max_input_bytes, workload)
        for round_index in range(rounds):
            order = ('plain','gzip') if round_index % 2 == 0 else ('gzip','plain')
            for encoding in order:
                measured = _sample(fixture['paths'][encoding], directory/'normalized.jsonl',
                                   events, max_input_bytes, fixture)
                samples.append(dict(round=round_index+1, encoding=encoding, **measured))
    summary = {}
    for encoding in ('plain','gzip'):
        selected = [x for x in samples if x['encoding'] == encoding]
        summary[encoding] = dict(
            median_wall_seconds=statistics.median(x['wall_seconds'] for x in selected),
            median_events_per_second=statistics.median(events/x['wall_seconds'] for x in selected),
            maximum_process_peak_rss_bytes=max(x['peak_rss_bytes'] for x in selected))
    return dict(schema_version=1, workload=f'synthetic_{workload}_complete_file_normalization',
        events_per_sample=events, rounds_per_encoding=rounds, selected_max_input_bytes=max_input_bytes,
        expanded_input_bytes=fixture['expanded_bytes'], gzip_input_bytes=fixture['gzip_bytes'],
        expanded_input_sha256=fixture['source_sha256'], gzip_input_sha256=fixture['gzip_sha256'],
        normalized_output_sha256=fixture['expected_sha256'], samples=samples, summary=summary,
        environment=dict(python_version=platform.python_version(), implementation=platform.python_implementation(),
            operating_system=platform.system(), architecture=platform.machine(),
            logical_cpu_count=os.cpu_count(), zlib_runtime_version=zlib.ZLIB_RUNTIME_VERSION),
        timed_work=['open and detect input','expanded-byte guard and gzip decoding','UTF-8 and JSON decoding',
            'normalization and JSON serialization','private output write, flush, fsync and replace'],
        limitations=[
            'Synthetic owned files only; no caller-supplied telemetry or network activity.',
            'Fixture generation, shared-normalizer reference, interpreter startup/imports and output verification are outside wall/CPU timing.',
            'Peak RSS is a whole child-process lifetime high-water mark, including launch before exec, imports and verification, not incremental memory or a quota.',
            'OS cache is uncontrolled and likely warm; format order alternates. This is not cold-storage or production capacity evidence.',
            'Parent generation/reference costs, correlation, report replay, ATT&CK mapping, sensors and concurrency are unmeasured.',
            'Reference parity uses the same normalizer and does not establish detection accuracy.',
            'The benchmark does not select or change input budgets.'],
        temporary_workload_artifacts_retained=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--workload', choices=tuple(WORKLOADS), default='zeek')
    parser.add_argument('--events', type=int, default=50_000)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--max-input-bytes', type=int, default=DEFAULT_INPUT_BYTES)
    parser.add_argument('--output','-o', default='-')
    args = parser.parse_args(argv)
    try:
        result = benchmark_files(events=args.events, rounds=args.rounds, max_input_bytes=args.max_input_bytes,
                                 workload=args.workload)
        rendered = json.dumps(result, sort_keys=True, indent=2, allow_nan=False)+'\n'
        if args.output == '-':
            sys.stdout.write(rendered)
        else:
            with _file_output(Path(args.output)) as target:
                target.write(rendered)
    except Exception:
        print('error: file benchmark failed; check workload bounds, local runtime and output', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
