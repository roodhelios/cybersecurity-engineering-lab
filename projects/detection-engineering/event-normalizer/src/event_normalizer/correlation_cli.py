"""Correlate a bounded batch of local Suricata and Zeek JSON Lines."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import sys
from pathlib import Path
from typing import Sequence, TextIO

from .jsonl_source import DEFAULT_INPUT_BYTES, JsonlSourceError, input_byte_limit, open_jsonl
from .cli import JsonlInputError, _file_output
from .correlation import correlate_repeated_attempts
from .normalizer import NormalizationError, normalize_event


MAX_LINE_CHARS = 1024 * 1024
MAX_EVENTS = 10000


def correlate_jsonl(
    source: TextIO, *, source_name: str = "<stdin>", include_evidence: bool = False,
    include_source_counts: bool = False,
) -> dict:
    """Validate the complete batch before producing any findings."""
    events = []
    references = []
    line_number = 0
    while True:
        line = source.readline(MAX_LINE_CHARS + 1)
        if not line:
            break
        line_number += 1
        if len(line) > MAX_LINE_CHARS:
            raise JsonlInputError(f"{source_name}:{line_number}: line exceeds 1 Mi characters")
        if not line.strip():
            continue
        if len(events) >= MAX_EVENTS:
            raise JsonlInputError(f"{source_name}:{line_number}: batch exceeds 10000 events")
        try:
            raw = json.loads(line)
            events.append(normalize_event(raw))
            if include_evidence:
                canonical = json.dumps(raw, sort_keys=True, ensure_ascii=False,
                                       separators=(",", ":"), allow_nan=False).encode("utf-8")
                references.append({"line_number": line_number,
                                   "event_sha256": hashlib.sha256(canonical).hexdigest()})
        except (ValueError, NormalizationError, RecursionError) as exc:
            raise JsonlInputError(f"{source_name}:{line_number}: invalid event") from exc
    findings = correlate_repeated_attempts(events)
    rendered = []
    for finding in findings:
        value = finding.to_dict()
        if include_evidence:
            value["evidence"] = [references[index] for index in finding.event_indices]
        rendered.append(value)
    result = {
        "schema_version": 2 if include_evidence else 1,
        "events_read": len(events),
        "finding_count": len(findings),
        "findings": rendered,
    }
    if include_source_counts:
        result["events_by_source"] = dict(Counter(event.source for event in events))
    return result


def main(argv: Sequence[str] | None = None) -> int:
    """Print one JSON report, or return 2 without a partial success report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", default="-", help="plain/gzip JSONL file, or - for text stdin")
    parser.add_argument("--include-evidence", action="store_true",
                        help="emit version 2 with source lines and canonical event digests")
    parser.add_argument('-o', '--output', default='-',
        help='replace a file only after complete validation, or - for stdout (default: -)')
    parser.add_argument("--max-input-bytes", type=input_byte_limit, default=DEFAULT_INPUT_BYTES,
        help="expanded file byte budget, 1 byte to 1 GiB (default: 16 MiB)")
    args = parser.parse_args(argv)
    try:
        if args.input != '-' and args.output != '-':
            source_path, output_path = Path(args.input), Path(args.output)
            if (source_path.resolve() == output_path.resolve() or
                    (output_path.exists() and source_path.samefile(output_path))):
                raise ValueError('input and output paths must be different')
        if args.input == "-":
            result = correlate_jsonl(sys.stdin, include_evidence=args.include_evidence)
        else:
            with open_jsonl(args.input, max_bytes=args.max_input_bytes) as source:
                result = correlate_jsonl(source, source_name=args.input,
                                         include_evidence=args.include_evidence)
        rendered = json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + '\n'
        if args.output == '-':
            print(rendered, end='')
        else:
            with _file_output(Path(args.output)) as destination:
                destination.write(rendered)
    except (ValueError, JsonlSourceError, OSError, UnicodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
