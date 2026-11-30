"""Retain saved capture-loss interval claims beside unchanged TCP reset findings."""

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from decimal import Decimal, localcontext
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

import tcp_reset_review as reset

MAX_LOSS_BYTES = 2 * 1024 * 1024
MAX_REPORT_BYTES = 32 * 1024 * 1024
SCALE = 10 ** 18
MAX_EPOCH = 253402300799


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def _pin(data, expected, limit):
    if (type(data) is not bytes or len(data) > limit or type(expected) is not str or
            re.fullmatch('[0-9a-f]{64}', expected) is None or _digest(data) != expected):
        raise ValueError('bounded original bytes must match independent pin')


def _units(value, maximum):
    if (type(value) not in (int, Decimal) or not Decimal(value).is_finite() or
            not 0 <= value <= maximum or Decimal(value).as_tuple().exponent < -18):
        raise ValueError('bounded nonnegative decimal with at most 18 fractional digits required')
    with localcontext() as ctx:
        ctx.prec = 64
        return int(Decimal(value) * SCALE)


def _number(units):
    whole, part = divmod(units, SCALE)
    return str(whole) + ('.' + f'{part:018d}'.rstrip('0') if part else '')


def _peer(value):
    if type(value) is not str or re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', value) is None:
        raise ValueError('bounded exact peer name required')
    return value


def _rows(data):
    lines = data.split(b'\n') if data else []
    if lines and lines[-1] == b'': lines.pop()
    if len(lines) > reset.MAX_RECORDS:
        raise ValueError('capture-loss record limit exceeded')
    peers = defaultdict(list)
    for line, raw in enumerate(lines, 1):
        if raw.endswith(b'\r'): raw = raw[:-1]
        if not raw or len(raw) > reset.MAX_LINE_BYTES:
            raise ValueError('bounded nonempty loss record required')
        row = json.loads(raw.decode('utf-8'), object_pairs_hook=reset._pairs,
                         parse_float=reset._decimal, parse_constant=reset._constant)
        if type(row) is not dict or not {'ts', 'ts_delta', 'peer', 'gaps', 'acks', 'percent_lost'} <= set(row):
            raise ValueError('required saved CaptureLoss fields missing')
        end, duration = _units(row['ts'], MAX_EPOCH), _units(row['ts_delta'], 86400)
        if not 0 < duration <= end:
            raise ValueError('positive supported measurement interval required')
        for name in ('gaps', 'acks'):
            if type(row[name]) is not int or not 0 <= row[name] <= 2 ** 64 - 1:
                raise ValueError('bounded unsigned count required')
        percent = _units(row['percent_lost'], 100)
        signal = ('no_ack_signal' if row['acks'] == 0 else
                  'gap_or_loss_reported' if row['gaps'] > 0 or percent > 0 else 'no_gap_or_loss_reported')
        peers[_peer(row['peer'])].append(dict(start=end-duration, end=end,
            measurement=dict(line=line, line_sha256=_digest(raw), start_epoch=_number(end-duration),
                end_epoch=_number(end), interval_seconds=_number(duration), gaps=row['gaps'],
                acks=row['acks'], percent_lost=_number(percent), signal=signal,
                gap_or_loss_claim=row['gaps'] > 0 or percent > 0)))
    for rows in peers.values():
        rows.sort(key=lambda r:(r['start'], r['end']))
        if any(b['start'] < a['end'] for a, b in zip(rows, rows[1:])):
            raise ValueError('overlapping same-peer measurement intervals are ambiguous')
    return peers, len(lines)


def review_quality(source, loss, *, expected_source_sha256, expected_loss_sha256,
                   scope, peer, min_resets, window_seconds):
    _pin(source, expected_source_sha256, reset.MAX_BYTES)
    _pin(loss, expected_loss_sha256, MAX_LOSS_BYTES)
    _peer(peer)
    base = reset.review_bytes(source, scope=scope, min_resets=min_resets, window_seconds=window_seconds)
    peers, count = _rows(loss)
    selected = peers.get(peer, [])
    ends = [r['end'] for r in selected]
    clocks = {}
    for line, raw in enumerate(source.split(b'\n'), 1):
        if not raw and line > base['record_count']: break
        row = reset._record(raw[:-1] if raw.endswith(b'\r') else raw, line)
        clocks[row['uid']] = row['ts_us'] * (SCALE // 1000000)
    findings, signals = [], Counter()
    for position, finding in enumerate(base['findings'], 1):
        evidence = []
        for original in finding['evidence']:
            instant = clocks[original['uid']]
            index = bisect_left(ends, instant)
            match = selected[index] if index < len(selected) and selected[index]['start'] < instant else None
            signal = match['measurement']['signal'] if match else 'no_measurement_supplied'
            signals[signal] += 1
            evidence.append(dict(uid=original['uid'], connection_line=original['line'],
                measurement_line=match['measurement']['line'] if match else None, signal=signal))
        findings.append(dict(finding_record=position, evidence=evidence))
    model = {name:_digest((Path(__file__).parent/name).read_bytes())
             for name in ('capture_quality.py', 'tcp_reset_review.py')}
    report = dict(schema_version=1, report_type='saved-tcp-reset-capture-quality', scope=scope, peer=peer,
        source_sha256=expected_source_sha256, loss_sha256=expected_loss_sha256,
        model_sha256=_digest(_canonical(model)), reset_review=base, finding_quality=findings,
        loss_record_count=count, selected_peer_measurement_count=len(selected),
        other_peer_record_count=count-len(selected), measurements=[r['measurement'] for r in selected],
        finding_connection_signal_counts=dict(sorted(signals.items())),
        findings_suppressed=0, collection_completeness_verified=False, sensor_association_verified=False,
        reset_cause_verified=False,
        interpretation='Saved measurement claims only. Intervals use (ts - ts_delta, ts]. '
            'A matching timestamp is not proof the peer observed that connection. No-ACK and missing '
            'measurement states remain explicit. Zero reported loss is not complete capture, '
            'and gap evidence does not establish where loss occurred. Counts and supplied percentages '
            'are retained independently, never averaged or used to resolve findings. Source authenticity, '
            'clock alignment, live sensor quality and reset cause remain unverified.')
    if len(_canonical(report)) + 1 > MAX_REPORT_BYTES:
        raise ValueError('quality review exceeds bound')
    return report


def verify_quality(source, loss, report, *, expected_report_sha256, **options):
    _pin(report, expected_report_sha256, MAX_REPORT_BYTES)
    expected = review_quality(source, loss, **options)
    received = json.loads(report.decode('utf-8'), object_pairs_hook=reset._pairs, parse_constant=reset._constant)
    if _canonical(received) != _canonical(expected):
        raise ValueError('complete capture-quality review did not reproduce')
    return dict(status='tcp_reset_capture_quality_reproduced', report_sha256=expected_report_sha256,
        finding_count=len(expected['reset_review']['findings']),
        finding_connection_signal_counts=expected['finding_connection_signal_counts'],
        collection_completeness_verified=False, sensor_association_verified=False, reset_cause_verified=False)


def _read(path, limit):
    if os.name != 'posix': raise ValueError('bounded no-follow inputs require POSIX')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('bounded regular file required')
        data = stream.read(limit + 1)
    if len(data) > limit: raise ValueError('input exceeds bound')
    return data


def exercise():
    root = Path(__file__).parent/'examples'
    source, loss = (root/'connections.jsonl').read_bytes(), (root/'capture-loss.jsonl').read_bytes()
    options = dict(scope='synthetic', peer='fixture-worker', min_resets=3, window_seconds=60,
                   expected_source_sha256=_digest(source), expected_loss_sha256=_digest(loss))
    data = _canonical(review_quality(source, loss, **options)) + b'\n'
    result = verify_quality(source, loss, data, expected_report_sha256=_digest(data), **options)
    if result['finding_connection_signal_counts'] != dict(gap_or_loss_reported=1,
            no_ack_signal=1, no_measurement_supplied=1):
        raise ValueError('fixture coverage differs')
    return dict(result, status='tcp_reset_capture_quality_exercise_passed', findings_suppressed=0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True); commands.add_parser('demo')
    for name in ('review', 'verify'):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument('source', type=Path); sub.add_argument('loss', type=Path)
        for field in ('source', 'loss'): sub.add_argument('--expected-'+field+'-sha256', required=True)
        sub.add_argument('--scope', choices=('synthetic', 'owned', 'authorized'), required=True)
        sub.add_argument('--peer', required=True)
        for field in ('min-resets', 'window-seconds'): sub.add_argument('--'+field, type=int, required=True)
        if name == 'review': sub.add_argument('--output', type=Path, required=True)
        else:
            sub.add_argument('report', type=Path); sub.add_argument('--expected-report-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo': result = exercise()
        else:
            options = {k:getattr(args,k) for k in ('scope', 'peer', 'min_resets', 'window_seconds',
                                                  'expected_source_sha256', 'expected_loss_sha256')}
            source, loss = _read(args.source, reset.MAX_BYTES), _read(args.loss, MAX_LOSS_BYTES)
            if args.command == 'verify':
                result = verify_quality(source, loss, _read(args.report, MAX_REPORT_BYTES),
                    expected_report_sha256=args.expected_report_sha256, **options)
            else:
                report = review_quality(source, loss, **options); data = _canonical(report) + b'\n'
                reset._publish(args.output, data.decode('utf-8'))
                result = dict(status='tcp_reset_capture_quality_created', report_sha256=_digest(data),
                    finding_count=len(report['reset_review']['findings']), findings_suppressed=0,
                    collection_completeness_verified=False)
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OverflowError):
        print('error: capture-quality review failed; check private originals, pins, peer and selected bounds', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
