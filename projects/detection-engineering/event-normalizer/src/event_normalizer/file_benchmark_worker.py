"""Fixed child process for measuring complete saved-file normalization."""

import argparse
from contextlib import redirect_stderr
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
import time

from .cli import main as normalize


def measure(source, output, event_count, byte_limit):
    """Time the real file command, then check its complete output outside timing."""
    if sys.platform not in ('linux','darwin'):
        raise ValueError('unsupported peak RSS units')
    import resource
    wall_start = time.perf_counter()
    cpu_start = time.process_time()
    with redirect_stderr(StringIO()):
        code = normalize([str(source), '--output', str(output), '--max-input-bytes', str(byte_limit)])
    cpu = time.process_time() - cpu_start
    wall = time.perf_counter() - wall_start
    if code or wall <= 0 or cpu < 0:
        raise ValueError('complete normalization did not succeed')
    digest = hashlib.sha256(); lines = size = 0
    with Path(output).open('rb') as stream:
        while block := stream.read(65536):
            digest.update(block); lines += block.count(b'\n'); size += len(block)
    if lines != event_count:
        raise ValueError('normalized event count differs from selected workload')
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == 'linux':
        peak *= 1024
    return dict(wall_seconds=wall, cpu_seconds=cpu, peak_rss_bytes=int(peak),
                output_sha256=digest.hexdigest(), output_bytes=size, output_events=lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('events', type=int)
    parser.add_argument('byte_limit', type=int)
    args = parser.parse_args(argv)
    try:
        result = measure(args.source, args.output, args.events, args.byte_limit)
    except Exception:
        print('error: complete file benchmark worker failed', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
