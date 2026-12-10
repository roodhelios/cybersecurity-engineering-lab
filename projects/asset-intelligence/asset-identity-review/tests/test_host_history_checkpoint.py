"""Checkpoint comparison covers the whole native consent journal, not only heads."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import host_history_checkpoint as checkpoint
from demo_host_history_checkpoint import exercise
from demo_host_transfer_cli import prepare
from demo_source_claims import run
from host_assignment import HostAssignments
from host_transfer import ConsentedHostAssignments
from host_transfer_cli import main as transfer
import host_responsibility as owners


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        network = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        network.start()
        self.addCleanup(network.stop)
        self.database, _, self.proposed, self.sign = prepare(self.root)

    def capture(self, name='checkpoint.json'):
        output = self.root/name
        result = checkpoint.create_checkpoint(self.database, output)
        return output, result['checkpoint_sha256']

    def advance(self):
        consent = self.root/'consent.json'
        signed = run(transfer, [*self.sign, '--output', str(consent)])
        options = ['--old-policy', str(self.root/'owners.json'), '--expected-old-policy-sha256',
            owners._sha((self.root/'owners.json').read_bytes()), '--consent', str(consent),
            '--expected-consent-sha256', signed['output_sha256']]
        run(transfer, ['apply', *self.proposed, *options, '--output', str(self.root/'transfer.json')])

    def test_native_cli_exercise_and_help(self):
        self.assertTrue(exercise()['older_valid_copy_rejected'])
        child = subprocess.run([sys.executable, str(ROOT/'host_history_checkpoint.py'), '--help'],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(child.returncode, 0)
        self.assertIn('verify', child.stdout)

    def test_exact_history_and_private_file_contract(self):
        before = self.database.read_bytes()
        path, pin = self.capture()
        result = run(checkpoint.main, ['verify', str(self.database), '--checkpoint', str(path),
            '--expected-sha256', pin])
        self.assertEqual(result['event_count'], 1)
        self.assertEqual(result['assignment_count'], 1)
        self.assertTrue(result['selected_history_matched'])
        for field in ('historical_signatures_reverified','current_authority_reverified',
                      'latest_checkpoint_verified','global_exclusivity_verified','asset_ownership_verified'):
            self.assertFalse(result[field])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.database.read_bytes(), before)

    def test_older_valid_copy_and_advanced_history_both_differ(self):
        older = self.database.read_bytes()
        first, first_pin = self.capture('first.json')
        self.advance()
        current, current_pin = self.capture('current.json')
        advanced = self.database.read_bytes()
        with self.assertRaises(ValueError):
            checkpoint.verify_checkpoint(self.database, first.read_bytes(), expected_sha256=first_pin)
        self.assertEqual(self.database.read_bytes(), advanced)
        self.database.write_bytes(older)
        # The older copy is internally valid, yet does not match the selected later checkpoint.
        self.assertEqual(ConsentedHostAssignments(self.database).inspect()['event_count'], 1)
        with self.assertRaises(ValueError):
            checkpoint.verify_checkpoint(self.database, current.read_bytes(), expected_sha256=current_pin)
        self.assertEqual(self.database.read_bytes(), older)

    def test_logical_checkpoint_survives_a_distinct_sqlite_layout(self):
        path, pin = self.capture()
        copied = self.root/'copied.sqlite'
        shutil.copyfile(self.database, copied)
        copied.chmod(0o600)
        with sqlite3.connect(copied) as connection:
            connection.execute('VACUUM')
        self.assertTrue(checkpoint.verify_checkpoint(copied, path.read_bytes(),
            expected_sha256=pin)['selected_history_matched'])

    def test_pin_and_bound_fail_before_journal_access_or_json_interpretation(self):
        path, pin = self.capture()
        with patch.object(checkpoint, 'build_checkpoint', side_effect=AssertionError('SQLite opened too soon')):
            for raw, selected in ((path.read_bytes(), '1'*64), (b'not json', pin),
                                  (b'', owners._sha(b'')), (b'x'*(checkpoint.LIMIT+1), '0'*64)):
                with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                    checkpoint.verify_checkpoint(self.database, raw, expected_sha256=selected)

    def test_repinned_incomplete_noncanonical_or_changed_document_rejects(self):
        path, _ = self.capture()
        value = json.loads(path.read_bytes())
        variants = [checkpoint._render(value | {'event_count': 0}),
            checkpoint._render(value | {'journal_version': 1}),
            checkpoint._render(value | {'extra': True}),
            checkpoint._render({k:v for k,v in value.items() if k != 'history_sha256'}),
            json.dumps(value, indent=2).encode(), b'not json']
        for raw in variants:
            with self.subTest(raw_length=len(raw)), self.assertRaises(ValueError):
                checkpoint.verify_checkpoint(self.database, raw, expected_sha256=owners._sha(raw))

    def test_same_heads_and_counts_do_not_hide_different_event_order(self):
        from asset_review import _canonical, _digest
        from host_assignment import ZERO
        # Add a second independent, structurally valid chain. Inspection does not reverify signatures.
        with sqlite3.connect(self.database) as connection:
            record = json.loads(connection.execute('SELECT record_json FROM assignment_event').fetchone()[0])
        other = dict(record, audience='other-triage', acceptance_sha256='a'*64, predecessor_sha256=ZERO)
        with sqlite3.connect(self.database) as connection:
            connection.execute('INSERT INTO assignment_event VALUES(?,?,?)', (2, _digest(other), _canonical(other).decode()))
        path, pin = self.capture()
        reordered = self.root/'reordered.sqlite'
        ConsentedHostAssignments.create(reordered)
        with sqlite3.connect(reordered) as connection:
            for sequence, event in enumerate((other, record), 1):
                connection.execute('INSERT INTO assignment_event VALUES(?,?,?)',
                    (sequence, _digest(event), _canonical(event).decode()))
        self.assertEqual(ConsentedHostAssignments(self.database).inspect(),
                         ConsentedHostAssignments(reordered).inspect())
        with self.assertRaises(ValueError):
            checkpoint.verify_checkpoint(reordered, path.read_bytes(), expected_sha256=pin)

    def test_legacy_profile_and_tampered_chain_reject_without_mutation(self):
        path, pin = self.capture()
        legacy = HostAssignments.create(self.root/'legacy.sqlite')
        with self.assertRaises(ValueError):
            checkpoint.verify_checkpoint(legacy.path, path.read_bytes(), expected_sha256=pin)
        with sqlite3.connect(self.database) as connection:
            connection.execute("UPDATE assignment_event SET assignment_sha256=?", ('1'*64,))
        before = self.database.read_bytes()
        with self.assertRaises(ValueError): checkpoint.build_checkpoint(self.database)
        self.assertEqual(self.database.read_bytes(), before)

    def test_empty_checkpoint_is_valid_but_does_not_enroll_database_identity(self):
        empty = self.root/'empty.sqlite'
        ConsentedHostAssignments.create(empty)
        path = self.root/'empty.json'
        result = checkpoint.create_checkpoint(empty, path)
        self.assertEqual(result['event_count'], 0)
        self.assertEqual(result['assignment_count'], 0)
        another = self.root/'another-empty.sqlite'
        ConsentedHostAssignments.create(another)
        self.assertTrue(checkpoint.verify_checkpoint(another, path.read_bytes(),
            expected_sha256=result['checkpoint_sha256'])['selected_history_matched'])

    def test_existing_output_rejects_before_database_access(self):
        output = self.root/'keep.json'
        output.write_bytes(b'preserve')
        with patch.object(checkpoint, 'build_checkpoint', side_effect=AssertionError('unexpected read')):
            with self.assertRaises(ValueError): checkpoint.create_checkpoint(self.database, output)
        self.assertEqual(output.read_bytes(), b'preserve')

    def test_unsafe_checkpoint_files_reject(self):
        path, _ = self.capture()
        path.chmod(0o644)
        with self.assertRaises(ValueError): checkpoint._read_checkpoint(path)
        path.chmod(0o600)
        link = self.root/'link.json'
        link.symlink_to(path)
        with self.assertRaises(OSError): checkpoint._read_checkpoint(link)
        link.unlink()
        import os
        os.link(path, link)
        with self.assertRaises(ValueError): checkpoint._read_checkpoint(path)

    def test_cli_error_is_minimized_and_read_only(self):
        path, _ = self.capture()
        before = self.database.read_bytes()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(checkpoint.main(['verify', str(self.database), '--checkpoint', str(path),
                '--expected-sha256', '1'*64]), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'error: host history checkpoint failed; preserve private journal '
            'and independently selected pin\n')
        self.assertEqual(self.database.read_bytes(), before)


if __name__ == '__main__': unittest.main()
