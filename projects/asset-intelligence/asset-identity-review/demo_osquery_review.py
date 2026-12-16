"""Run the saved-export host review with inert fixtures and no collector process."""

import json
import hashlib
import tempfile
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
from pathlib import Path
import sys
from unittest.mock import patch

from osquery_review import review_export
import osquery_review as creator
import osquery_receipt as recipient

ROOT = Path(__file__).resolve().parent/'examples'
CONTEXT_PIN = '6d7de76558e24c812d5d60966cdf10f6c646c9c237f81710bdd93ba53aec576d'


def exercise():
    original = (ROOT/'osquery-system-info.json').read_bytes()
    context = (ROOT/'osquery-context.json').read_bytes()
    peer = (ROOT/'osquery-peer.json').read_bytes()
    # This fixed public-fixture pin is not an operational source trust anchor.
    pin = CONTEXT_PIN
    with patch('socket.socket', side_effect=AssertionError('network forbidden')):
        result = review_export(original, context, [peer], expected_context_sha256=pin)
        if (result['record_count'], result['group_count'], result['matched_group_count'],
                result['unresolved_component_count']) != (4, 3, 1, 0):
            raise ValueError('unexpected identity review')
        rejected = 0
        for data, claimed_pin in ((original+b'\n', pin), (original, '0'*64)):
            try:
                review_export(data, context, [peer], expected_context_sha256=claimed_pin)
            except ValueError:
                rejected += 1
            else:
                raise ValueError('altered source/context accepted')
    # Exercise real legacy creation and new recipient CLI using retained native-format originals.
    with tempfile.TemporaryDirectory(prefix='osquery-recipient-') as temporary:
        root = Path(temporary)
        for name, raw in [('export.json',original),('context.json',context),('peer.json',peer)]:
            path = root/name; path.write_bytes(raw); path.chmod(0o600)
        report = root/'review.json'; receipt = root/'receipt.json'
        with redirect_stdout(StringIO()):
            code = creator.main([str(root/'export.json'),'--context',str(root/'context.json'),
                '--expected-context-sha256',pin,'--peer-source',str(root/'peer.json'),'--output',str(report)])
        if code != 0: raise ValueError('original saved review CLI failed')
        original_report = report.read_bytes()
        args = [str(root/'export.json'),str(root/'context.json'),str(report),
            '--peer-source',str(root/'peer.json'),'--expected-peer-sha256',hashlib.sha256(peer).hexdigest(),
            '--expected-export-sha256',hashlib.sha256(original).hexdigest(),
            '--expected-context-sha256',pin,'--expected-report-sha256',hashlib.sha256(original_report).hexdigest(),
            '--namespace','synthetic-assets','--scope','synthetic','--output',str(receipt)]
        with patch('socket.socket',side_effect=AssertionError('network forbidden')),redirect_stdout(StringIO()):
            code = recipient.main(args)
        if code != 0 or receipt.stat().st_mode & 0o777 != 0o600:
            raise ValueError('private recipient reproduction failed')
        retained = receipt.read_bytes()
        edited = json.loads(original_report); edited['native_import']['original_row_count'] = 1
        report.write_bytes(creator._canonical(edited))
        changed = list(args);changed[changed.index('--expected-report-sha256')+1] = hashlib.sha256(report.read_bytes()).hexdigest()
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            if recipient.main(changed) != 2: raise ValueError('repinned changed lineage accepted')
        if receipt.read_bytes() != retained or [p.read_bytes() for p in (root/'export.json',root/'context.json',root/'peer.json')] != [original,context,peer]:
            raise ValueError('recipient changed retained originals or receipt')
    return dict(status='osquery_host_review_exercise_passed', record_count=4, group_count=3,
        matched_group_count=1, unresolved_component_count=0, negative_cases_rejected=rejected,
        original_row_count=2, collector_executed=False, complete_recipient_reproduced=True,
        repinned_lineage_edit_rejected=True,
        interpretation='Synthetic saved bytes and collection claims only. No source authentication, '
        'physical identity, current state, coverage or accepted ownership is established.')


def main():
    try:
        result = exercise()
    except (OSError, ValueError, TypeError, KeyError):
        print('error: saved-host exercise failed; check bundled fixtures', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
