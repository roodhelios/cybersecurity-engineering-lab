import base64
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import demo_source_policy_state as demo
import source_policy_state as policy
from asset_review import _canonical


class PolicyStateTests(unittest.TestCase):
    def setUp(self):
        try:
            import nacl.signing
        except ImportError:
            self.skipTest('optional PyNaCl required')
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key, _, self.context = demo.prepare(self.root)
        self.authority = (self.root / 'authority.json').read_bytes()
        self.issuer = (self.root / 'issuer.json').read_bytes()
        self.path = self.root / 'state.json'
        guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def issue(self, sequence=1, previous=None, **extra):
        options = dict(expected_authority_sha256=policy.digest(self.authority), **self.context,
            signing_key=self.key, sequence=sequence, previous_update_sha256=previous,
            issued_at='2026-11-17T00:01:00Z', expires_at='2026-11-17T00:31:00Z')
        options.update(extra)
        return policy.issue_update(self.authority, self.issuer, **options)

    def select(self, update, state=None, **extra):
        options = dict(expected_authority_sha256=policy.digest(self.authority), **self.context,
            expected_update_sha256=policy.digest(update), expected_state_sha256=state)
        options.update(extra)
        return policy.select_policy(self.path, self.authority, self.issuer, update, **options)

    def verify(self, update, **extra):
        options = dict(expected_authority_sha256=policy.digest(self.authority), **self.context,
            expected_update_sha256=policy.digest(update)); options.update(extra)
        return policy.verify_update(self.authority, self.issuer, update, **options)

    def signed_mutation(self, update, **changes):
        value = json.loads(update); value.update(changes)
        value['signature_b64'] = base64.b64encode(self.key.sign(policy._message(value)).signature).decode('ascii')
        return _canonical(value)

    def test_native_cli_end_to_end_preserves_conflict_and_rejects_old_bundle(self):
        result = demo.exercise()
        self.assertEqual(result['selected_sequence'], 2)
        self.assertEqual(result['group_count'], 6)
        self.assertEqual(result['unresolved_component_count'], 1)
        self.assertTrue(result['old_bundle_rejected'])
        for flag in ('selected_csv_reproduced','stale_table_state_rejected','revoked_table_bundle_rejected'):
            self.assertTrue(result[flag])
        self.assertFalse(result['global_latest_verified'])

    def test_signed_context_purpose_types_bounds_and_windows(self):
        update = self.issue()
        for changes in (dict(audience='other-reviewer'), dict(purpose='lab-asset-source-claim-v1'),
                        dict(sequence=True), dict(sequence=0), dict(sequence=1_000_001),
                        dict(previous_update_sha256='0'*64), dict(issuer_sha256='0'*64),
                        dict(authority_sha256='0'*64), dict(key_id='other-issuer'),
                        dict(expires_at='2026-11-17T02:00:00Z')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.verify(self.signed_mutation(update, **changes))
        for at in ('2026-11-17T00:00:59Z', '2026-11-17T00:31:00Z'):
            with self.assertRaises(ValueError): self.verify(update, at=at)
        value = json.loads(update); value['signature_b64'] = base64.b64encode(b'\0'*64).decode()
        with self.assertRaises(ValueError): self.verify(_canonical(value))

    def test_pins_wrong_issuer_malformed_json_and_revoked_issuer(self):
        update = self.issue()
        for option in ('expected_update_sha256', 'expected_authority_sha256', 'expected_issuer_sha256'):
            with self.assertRaises(ValueError): self.verify(update, **{option: '0'*64})
        with self.assertRaises(ValueError): self.verify(b'{"a":1,"a":2}')
        SigningKey, _, _ = policy.auth._crypto()
        with self.assertRaises(ValueError): self.issue(signing_key=SigningKey.generate())
        for changes in (dict(status='revoked'), dict(maximum_validity_seconds=True), dict(extra='field')):
            value = json.loads(self.issuer); value.update(changes)
            self.issuer = _canonical(value); self.context['expected_issuer_sha256'] = policy.digest(self.issuer)
            with self.assertRaises(ValueError): self.issue()
            value.pop('extra', None); value['status'] = 'active'; value['maximum_validity_seconds'] = 3600
            self.issuer = _canonical(value); self.context['expected_issuer_sha256'] = policy.digest(self.issuer)

    def test_exact_successor_only_and_state_rollback_against_retained_pin(self):
        first = self.issue(); head = self.select(first); original = self.path.read_bytes()
        for update in (first, self.issue(3, policy.digest(first)), self.issue(2, '0'*64)):
            with self.assertRaises(ValueError): self.select(update, head['state_sha256'])
            self.assertEqual(self.path.read_bytes(), original)
        second = self.issue(2, policy.digest(first))
        advanced = self.select(second, head['state_sha256'])
        state = json.loads(self.path.read_bytes())
        self.assertEqual(state['previous_state_sha256'], head['state_sha256'])
        self.path.write_bytes(original)
        with self.assertRaises(ValueError):
            policy._snapshot(self.path, advanced['state_sha256'], self.issuer, self.context)

    def test_expired_head_rejects_review_but_allows_current_signed_successor(self):
        first = self.issue(); head = self.select(first)
        later = dict(self.context, at='2026-11-17T00:32:00Z')
        with self.assertRaises(ValueError): policy._snapshot(self.path, head['state_sha256'], self.issuer, later)
        second = self.issue(2, policy.digest(first), issued_at='2026-11-17T00:32:00Z',
            expires_at='2026-11-17T01:00:00Z', at=later['at'])
        self.assertEqual(self.select(second, head['state_sha256'], at=later['at'])['sequence'], 2)

    def test_repinned_state_cannot_forge_signed_sequence_or_embedded_update(self):
        first = self.issue(); self.select(first); original = self.path.read_bytes()
        for change in (dict(sequence=2, previous_state_sha256='0'*64),
                       dict(authority_sha256='0'*64), dict(audience='other-reviewer')):
            value = json.loads(original); value.update(change)
            data = _canonical(value); self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                policy._snapshot(self.path, policy.digest(data), self.issuer, self.context)
        value = json.loads(original); update = json.loads(value['update_json'])
        update['sequence'] = 2; update['previous_update_sha256'] = '0'*64
        forged = _canonical(update)
        value.update(sequence=2, previous_state_sha256='0'*64,
                     update_json=forged.decode(), update_sha256=policy.digest(forged))
        data = _canonical(value); self.path.write_bytes(data)
        with self.assertRaises(ValueError):
            policy._snapshot(self.path, policy.digest(data), self.issuer, self.context)

    def test_repinning_issuer_cannot_replace_the_retained_root(self):
        first = self.issue(); head = self.select(first); original = self.path.read_bytes()
        value = json.loads(self.issuer); value['key_id'] = 'different-issuer'
        self.issuer = _canonical(value); self.context['expected_issuer_sha256'] = policy.digest(self.issuer)
        replacement = self.issue(2, policy.digest(first))
        with self.assertRaises(ValueError): self.select(replacement, head['state_sha256'])
        self.assertEqual(self.path.read_bytes(), original)

    def test_existing_initialization_invalid_successor_and_replace_failure_preserve_state(self):
        first = self.issue(); head = self.select(first); original = self.path.read_bytes()
        with self.assertRaises(FileExistsError): self.select(first)
        second = self.issue(2, policy.digest(first))
        with patch.object(policy.os, 'replace', side_effect=OSError('synthetic failure')):
            with self.assertRaises(OSError): self.select(second, head['state_sha256'])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(list(self.root.glob('.policy-*')), [])
        with self.assertRaises(ValueError): self.select(second, '0'*64)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(Path(str(self.path)+'.lock').stat().st_mode), 0o600)

    def test_unsafe_state_and_lock_entries_reject_without_touching_target(self):
        first = self.issue(); head = self.select(first)
        second = self.issue(2, policy.digest(first)); original = self.path.read_bytes()
        self.path.chmod(0o644)
        with self.assertRaises(ValueError): self.select(second, head['state_sha256'])
        self.path.chmod(0o600)
        real = self.root / 'real'; self.path.rename(real); self.path.symlink_to(real)
        with self.assertRaises(OSError): self.select(second, head['state_sha256'])
        self.assertEqual(real.read_bytes(), original)
        self.path.unlink(); real.rename(self.path)
        lock = Path(str(self.path)+'.lock'); lock.unlink(); lock.symlink_to(real)
        with self.assertRaises(OSError): self.select(second, head['state_sha256'])
        self.assertEqual(self.path.read_bytes(), original)

    def test_two_native_processes_with_same_pin_have_one_winner(self):
        first = self.issue(); head = self.select(first)
        second = self.issue(2, policy.digest(first)); (self.root / 'update.json').write_bytes(second)
        common = ['advance', '--state', str(self.path), '--expected-state-sha256', head['state_sha256'],
            '--issuer', str(self.root / 'issuer.json'), '--authority', str(self.root / 'authority.json'),
            '--expected-authority-sha256', policy.digest(self.authority), '--update', str(self.root / 'update.json'),
            '--expected-update-sha256', policy.digest(second)]
        for k, v in self.context.items(): common += ['--'+k.replace('_', '-'), v]
        processes = [subprocess.Popen([sys.executable, str(ROOT / 'source_policy_state.py'), *common],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
        self.addCleanup(lambda: [p.kill() for p in processes if p.poll() is None])
        results = [p.communicate(timeout=20) for p in processes]
        self.assertEqual(sorted(p.returncode for p in processes), [0, 2])
        self.assertEqual(sum('advance_completed' in out for out, _ in results), 1)
        self.assertEqual(json.loads(self.path.read_bytes())['sequence'], 2)

    def test_issue_cli_wrong_pin_rejects_before_private_seed_access(self):
        args = ['issue', '--issuer', str(self.root / 'issuer.json'), '--authority', str(self.root / 'authority.json'),
            '--expected-authority-sha256', '0'*64, '--seed-file', str(self.root / 'issuer-seed'),
            '--sequence', '1', '--issued-at', '2026-11-17T00:01:00Z', '--expires-at', '2026-11-17T00:31:00Z',
            '--output', str(self.root / 'output')]
        for k, v in self.context.items(): args += ['--'+k.replace('_','-'), v]
        with patch.object(policy, '_seed', side_effect=AssertionError('private seed must remain unread')):
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(policy.main(args), 2)
        self.assertFalse((self.root / 'output').exists())

    def table_inputs(self):
        update=self.issue(); selected=self.select(update)
        originals=[(self.root/name).read_bytes() for name in ('cloud.json','endpoint.json')]
        requirements=(self.root/'source-requirements.json').read_bytes()
        common=dict(expected_requirements_sha256=policy.digest(requirements),
            expected_authority_sha256=policy.digest(self.authority),scope='synthetic',
            namespace='synthetic-assets',at=self.context['at'])
        claims=[]
        for number,rule in enumerate(json.loads(requirements)['sources']):
            signer=policy.auth._crypto()[0]((self.root/('seed-'+str(number))).read_bytes())
            claims.append(policy.auth.create_claim(originals[number],requirements,self.authority,
                source_id=rule['source_id'],signing_key=signer,issued_at='2026-11-17T00:01:00Z',
                expires_at='2026-11-17T00:31:00Z',**common))
        bundle=_canonical(dict(schema_version=1,claims=claims))
        inputs=(self.path,self.issuer,originals,requirements,bundle)
        options=dict(self.context,expected_state_sha256=selected['state_sha256'],
            expected_requirements_sha256=policy.digest(requirements),expected_bundle_sha256=policy.digest(bundle))
        return inputs,options,update

    def test_selected_table_keeps_all_groups_revision_and_honest_flags(self):
        import csv
        inputs,options,_=self.table_inputs();before=self.path.read_bytes()
        data,summary=policy.export_table(*inputs,**options)
        rows=list(csv.DictReader(StringIO(data.decode())))
        self.assertEqual(len(rows),6)
        self.assertEqual(sum(row['identity_status']=='unresolved_identity_conflict' for row in rows),2)
        for row in rows:
            self.assertEqual(row['state_sha256'],options['expected_state_sha256'])
            self.assertEqual(row['policy_sequence'],'1');self.assertEqual(row['policy_audience'],'local-reviewer')
            for name in ('selected_policy_revision_authenticated','collector_key_claims_verified'):
                self.assertEqual(row[name],'true')
            for name in ('global_latest_verified','source_truth_verified','collector_independence_verified'):
                self.assertEqual(row[name],'false')
        self.assertEqual(policy.verify_table(data,*inputs,expected_csv_sha256=policy.digest(data),**options)['status'],
            'selected_policy_identity_csv_reproduced')
        self.assertNotIn('policy_audience',summary);self.assertEqual(self.path.read_bytes(),before)

    def test_repinned_filtered_changed_flags_and_instant_do_not_reproduce_csv(self):
        inputs,options,_=self.table_inputs();data,_=policy.export_table(*inputs,**options)
        for changed in (b'\n'.join(data.splitlines()[:-1])+b'\n',
                        data.replace(b',true,true,false,false,false',b',true,true,true,false,false')):
            self.assertNotEqual(changed,data)
            with self.assertRaises(ValueError):policy.verify_table(changed,*inputs,
                expected_csv_sha256=policy.digest(changed),**options)
        for at in ('2026-11-17T00:03:00Z','2026-11-17T00:31:00Z'):
            with self.assertRaises(ValueError):policy.verify_table(data,*inputs,
                expected_csv_sha256=policy.digest(data),**(options|dict(at=at)))

    def test_csv_rejects_stale_state_and_old_bundle_after_revoking_advance(self):
        inputs,options,first=self.table_inputs();data,_=policy.export_table(*inputs,**options)
        value=json.loads(self.authority);value['sources'][0]['status']='revoked';self.authority=_canonical(value)
        second=self.issue(2,policy.digest(first));advanced=self.select(second,options['expected_state_sha256'])
        with patch.object(policy,'_render_csv',side_effect=AssertionError('must not render')):
            for pin in (options['expected_state_sha256'],advanced['state_sha256']):
                with self.assertRaises(ValueError):policy.verify_table(data,*inputs,
                    expected_csv_sha256=policy.digest(data),**(options|dict(expected_state_sha256=pin)))
        self.assertEqual(json.loads(self.path.read_bytes())['sequence'],2)

    def test_new_valid_revision_changes_table_binding_even_when_authority_is_unchanged(self):
        inputs,options,first=self.table_inputs();data,_=policy.export_table(*inputs,**options)
        second=self.issue(2,policy.digest(first));advanced=self.select(second,options['expected_state_sha256'])
        current=options|dict(expected_state_sha256=advanced['state_sha256'])
        new_data,summary=policy.export_table(*inputs,**current)
        self.assertEqual(summary['policy_sequence'],2);self.assertNotEqual(data,new_data)
        with self.assertRaises(ValueError):policy.verify_table(data,*inputs,
            expected_csv_sha256=policy.digest(data),**current)
        self.assertEqual(policy.verify_table(new_data,*inputs,expected_csv_sha256=policy.digest(new_data),
            **current)['policy_sequence'],2)

    def test_csv_pin_and_size_precede_state_review(self):
        inputs,options,_=self.table_inputs();data,_=policy.export_table(*inputs,**options)
        with patch.object(policy,'review_selected',side_effect=AssertionError('must not take state lock')):
            with self.assertRaises(ValueError):policy.verify_table(data,*inputs,expected_csv_sha256='0'*64,**options)
            with patch.object(policy,'MAX_CSV_BYTES',1),self.assertRaises(ValueError):
                policy.verify_table(data,*inputs,expected_csv_sha256=policy.digest(data),**options)

    def test_csv_invalid_source_signature_and_selected_context_reject_before_rendering(self):
        inputs,options,_=self.table_inputs();state_before=self.path.read_bytes()
        value=json.loads(inputs[-1]);value['claims'][0]['signature_b64']=value['claims'][1]['signature_b64']
        bundle=_canonical(value)
        with patch.object(policy,'_render_csv',side_effect=AssertionError('must not render')):
            with self.assertRaises(ValueError):policy.export_table(*inputs[:-1],bundle,
                **(options|dict(expected_bundle_sha256=policy.digest(bundle))))
            for changed in (dict(audience='other-reviewer'),dict(expected_issuer_sha256='0'*64)):
                with self.assertRaises(ValueError):policy.export_table(*inputs,**(options|changed))
        self.assertEqual(self.path.read_bytes(),state_before)

    def test_selected_csv_cli_private_publication_replay_and_existing_output(self):
        inputs,options,_=self.table_inputs();bundle=self.root/'table-bundle.json';bundle.write_bytes(inputs[-1])
        args=[str(self.root/name) for name in ('cloud.json','endpoint.json')]
        args+=['--state',str(self.path),'--issuer',str(self.root/'issuer.json'),
               '--requirements',str(self.root/'source-requirements.json'),'--bundle',str(bundle)]
        for name,value in options.items():args+=['--'+name.replace('_','-'),value]
        target=self.root/'table.csv';before=self.path.read_bytes()
        with redirect_stdout(StringIO()) as out:self.assertEqual(policy.main(['export-csv',*args,'--output',str(target)]),0)
        self.assertEqual(json.loads(out.getvalue())['status'],'selected_policy_identity_csv_created')
        for private in (str(self.root),'local-reviewer','collector-0'):self.assertNotIn(private,out.getvalue())
        saved=target.read_bytes();self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o600)
        with redirect_stdout(StringIO()) as out:self.assertEqual(policy.main(['verify-csv',*args,'--csv',str(target),
            '--expected-csv-sha256',policy.digest(saved)]),0)
        self.assertEqual(json.loads(out.getvalue())['status'],'selected_policy_identity_csv_reproduced')
        with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
            self.assertEqual(policy.main(['export-csv',*args,'--output',str(target)]),2)
        self.assertEqual(out.getvalue(),'');self.assertNotIn(str(self.root),err.getvalue())
        self.assertEqual(target.read_bytes(),saved);self.assertEqual(self.path.read_bytes(),before)


if __name__ == '__main__':
    unittest.main()
