"""Real local files, native signatures and SQLite through the public CLI."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import host_transfer_cli as cli
import host_responsibility as owners
from demo_host_transfer_cli import exercise, prepare
from demo_source_claims import run


class TransferCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.network = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        self.network.start()
        self.addCleanup(self.network.stop)
        self.database, self.initial, self.proposed, self.sign = prepare(self.root)

    def rejected(self, args):
        before = self.database.read_bytes()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(cli.main(args), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'error: host transfer failed; preserve private inputs, state and independent pins. '
            'Apply may have committed before receipt publication failed.\n')
        self.assertEqual(self.database.read_bytes(), before)

    def authorization(self):
        path = self.root/'consent.json'
        signed = run(cli.main, [*self.sign, '--output', str(path)])
        return ['--old-policy', str(self.root/'owners.json'), '--expected-old-policy-sha256',
            owners._sha((self.root/'owners.json').read_bytes()), '--consent', str(path),
            '--expected-consent-sha256', signed['output_sha256']]

    def test_native_file_flow_and_subprocess_help(self):
        self.assertEqual(exercise()['event_count'], 2)
        child = subprocess.run([sys.executable, str(ROOT/'host_transfer_cli.py'), '--help'],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(child.returncode, 0)
        self.assertIn('authorize', child.stdout)

    def test_unsigned_or_partial_transfer_rejects_without_receipt(self):
        output = self.root/'rejected.json'
        for extra in ([], ['--old-policy', str(self.root/'owners.json')]):
            self.rejected(['apply', *self.proposed, *extra, '--output', str(output)])
            self.assertFalse(output.exists())

    def test_wrong_context_candidate_or_old_policy_pin_precedes_seed_read(self):
        for flag in ('--expected-bundle-sha256', '--expected-candidate-sha256', '--expected-old-policy-sha256'):
            args = list(self.sign)
            args[args.index(flag)+1] = '1'*64
            with self.subTest(flag=flag), patch.object(cli, '_seed', side_effect=AssertionError('key read too soon')):
                self.rejected([*args, '--output', str(self.root/'not-signed.json')])
        candidate = self.root/'candidate.json'
        value = json.loads(candidate.read_bytes())
        value['owner_id'] = 'different-team'
        candidate.write_bytes(cli._canonical(value)+b'\n')
        args = list(self.sign)
        args[args.index('--expected-candidate-sha256')+1] = owners._sha(candidate.read_bytes())
        with patch.object(cli, '_seed', side_effect=AssertionError('key read too soon')):
            self.rejected([*args, '--output', str(self.root/'not-signed.json')])

    def test_existing_output_preflight_does_not_commit_transfer(self):
        auth = self.authorization()
        output = self.root/'keep.json'
        output.write_bytes(b'preserve')
        self.rejected(['apply', *self.proposed, *auth, '--output', str(output)])
        self.assertEqual(output.read_bytes(), b'preserve')

    def test_wrong_consent_and_unsafe_or_wrong_key_reject(self):
        auth = self.authorization()
        auth[-1] = '1'*64
        self.rejected(['apply', *self.proposed, *auth, '--output', str(self.root/'rejected.json')])
        seed = self.root/'owner.seed'
        seed.chmod(0o644)
        self.rejected([*self.sign, '--output', str(self.root/'unsafe.json')])
        seed.chmod(0o600)
        SigningKey, _, _ = owners.auth._crypto()
        seed.write_bytes(SigningKey.generate().encode())
        self.rejected([*self.sign, '--output', str(self.root/'wrong-key.json')])

    def test_stale_signer_and_legacy_profile_reject(self):
        auth = self.authorization()
        run(cli.main, ['apply', *self.proposed, *auth, '--output', str(self.root/'receipt.json')])
        with patch.object(cli, '_seed', side_effect=AssertionError('stale signer key read')):
            self.rejected([*self.sign, '--output', str(self.root/'stale.json')])
        from host_assignment import HostAssignments
        old = HostAssignments.create(self.root/'legacy.sqlite')
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(cli.main(['inspect', str(old.path), '--output', str(self.root/'legacy.json')]), 2)
            proposed = list(self.proposed)
            proposed[0] = str(old.path)
            self.assertEqual(cli.main(['candidate', *proposed, '--output', str(self.root/'legacy.json')]), 2)
        self.assertFalse((self.root/'legacy.json').exists())

    def test_receipt_failure_after_commit_can_be_retried(self):
        auth = self.authorization()
        with patch.object(cli, '_publish', side_effect=OSError('injected receipt failure')):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(['apply', *self.proposed, *auth, '--output', str(self.root/'receipt.json')]), 2)
                self.assertIn('may have committed', err.getvalue())
        run(cli.main, ['apply', *self.proposed, *auth, '--output', str(self.root/'retry.json')])
        self.assertFalse(json.loads((self.root/'retry.json').read_bytes())['inserted'])
        self.assertEqual(cli.ConsentedHostAssignments(self.database).inspect()['event_count'], 2)

    def test_signer_selects_exact_group_identity_with_another_head_first(self):
        # A separately scoped real acceptance sorts before the intended transfer.
        from demo_host_responsibility import prepare_fixture
        from host_assignment import ZERO
        extra = self.root/'other'
        extra.mkdir(mode=0o700)
        inputs, settings, policy, key, group, _, _ = prepare_fixture(extra)
        value = json.loads(policy)
        value['audience'] = 'aaa-triage'
        policy = cli._canonical(value)
        claim = owners.create_claim(inputs, settings, policy, expected_policy_sha256=owners._sha(policy),
            audience='aaa-triage', group_id=group['group_id'], signing_key=key,
            issued_at='2026-11-17T00:01:00Z', expires_at='2026-11-17T00:31:00Z')
        claims = cli._canonical(dict(schema_version=1, claims=[claim]))
        store = cli.ConsentedHostAssignments(self.database)
        store.apply(inputs, settings, policy, claims, group_id=group['group_id'], expected_revision=0,
            expected_assignment_sha256=ZERO, expected_policy_sha256=owners._sha(policy),
            expected_claims_sha256=owners._sha(claims), audience='aaa-triage')
        self.assertEqual(store.inspect()['assignments'][0]['record']['audience'], 'aaa-triage')
        auth = self.authorization()
        run(cli.main, ['apply', *self.proposed, *auth, '--output', str(self.root/'correct-group.json')])
        heads = store.inspect()['assignments']
        self.assertEqual([(x['record']['audience'], x['record']['revision']) for x in heads],
                         [('aaa-triage', 1), ('host-triage', 2)])


if __name__ == '__main__':
    unittest.main()
