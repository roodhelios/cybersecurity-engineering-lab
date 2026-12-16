"""Reproduce a received osquery host review from independently selected ordered originals."""

import argparse
import hashlib
import json
from pathlib import Path
import sys

import osquery_review as review


def verify(export, context_data, peers, report_data, *, expected_export_sha256,
           expected_context_sha256, expected_peer_sha256, expected_report_sha256, namespace, scope):
    # Select received report bytes first. All remaining pins precede any JSON interpretation.
    review._pin(report_data, expected_report_sha256, review.MAX_REPORT_BYTES)
    if (type(peers) is not list or type(expected_peer_sha256) is not list or
            not 1 <= len(peers) <= 7 or len(peers) != len(expected_peer_sha256)):
        raise ValueError('one to seven peers and matching ordered independent pins required')
    review._pin(context_data, expected_context_sha256, review.MAX_CONTEXT_BYTES)
    review._pin(export, expected_export_sha256, review.MAX_INPUT_BYTES)
    for peer, pin in zip(peers, expected_peer_sha256):
        review._pin(peer, pin, review.MAX_INPUT_BYTES)
    review._label(namespace)
    if scope not in ('synthetic', 'owned', 'authorized'):
        raise ValueError('independently selected review scope required')
    context = review.read_context(context_data, expected_sha256=expected_context_sha256)
    if context['namespace'] != namespace or context['scope'] != scope:
        raise ValueError('original context differs from selected namespace or scope')
    expected = review.review_export(export, context_data, peers, expected_context_sha256=expected_context_sha256)
    received = review._decode(report_data)
    if review._canonical(received) != review._canonical(expected):
        raise ValueError('complete original-row review and lineage did not reproduce')
    return dict(status='osquery_host_review_reproduced', schema_version=1,
        report_sha256=expected_report_sha256, original_export_sha256=expected_export_sha256,
        context_sha256=expected_context_sha256, ordered_peer_sha256=list(expected_peer_sha256),
        **{name:expected[name] for name in ('record_count','group_count','matched_group_count','unresolved_component_count')},
        original_row_count=expected['native_import']['original_row_count'], complete_review_reproduced=True,
        collector_executed=False, source_authenticated=False, physical_identity_verified=False,
        current_state_verified=False, ownership_accepted=False,
        interpretation='Every field of the received review reproduces under the current trusted implementation '
            'from the independently selected original export, context, ordered peers and report. Raw-export and '
            'derived-source digests remain distinct. This unsigned confirmation does not authenticate a collector, '
            'capture time, human, physical host, current policy, complete coverage or accepted ownership. '
            'UUID matches remain supplied claims and conflicts remain unresolved. No source or review is changed.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('export', type=Path)
    parser.add_argument('context', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--peer-source', action='append', type=Path, required=True)
    parser.add_argument('--expected-peer-sha256', action='append', required=True)
    for name in ('export','context','report'):
        parser.add_argument('--expected-' + name + '-sha256', required=True)
    parser.add_argument('--namespace', required=True)
    parser.add_argument('--scope', choices=('synthetic','owned','authorized'), required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        if not 1 <= len(args.peer_source) <= 7 or len(args.peer_source) != len(args.expected_peer_sha256):
            raise ValueError('complete ordered peer selection required')
        report_data = review._read(args.report, review.MAX_REPORT_BYTES)
        review._pin(report_data, args.expected_report_sha256, review.MAX_REPORT_BYTES)
        context_data = review._read(args.context, review.MAX_CONTEXT_BYTES)
        review._pin(context_data, args.expected_context_sha256, review.MAX_CONTEXT_BYTES)
        result = verify(review._read(args.export), context_data,
            [review._read(path) for path in args.peer_source], report_data,
            expected_export_sha256=args.expected_export_sha256, expected_context_sha256=args.expected_context_sha256,
            expected_peer_sha256=args.expected_peer_sha256, expected_report_sha256=args.expected_report_sha256,
            namespace=args.namespace, scope=args.scope)
        if args.output is not None:
            review._publish(args.output, review._canonical(result) + b'\n')
        # Keep linkable source pins and private namespace/host claims out of stdout.
        print(json.dumps({name:result[name] for name in ('status','record_count','group_count',
            'matched_group_count','unresolved_component_count','original_row_count','complete_review_reproduced',
            'collector_executed','source_authenticated','ownership_accepted')}, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: received osquery review failed; check independent report/context/original pins, peer order and scope',
            file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
