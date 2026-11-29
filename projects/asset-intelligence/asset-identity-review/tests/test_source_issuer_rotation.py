"""Use native temporary keys and processes for exact pinned issuer handovers."""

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
import demo_source_issuer_rotation as demo
import source_issuer_rotation as rotation
import source_policy_state as state
from asset_review import _canonical


class IssuerRotationTests(unittest.TestCase):
    def setUp(self):
        try:
            import nacl.signing
        except ImportError:
            self.skipTest('optional PyNaCl required')
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.path = self.root / 'state.json'
        self.old_key, self.new_key, _, self.options = demo.prepare(self.root)
        self.inputs = [(self.root / name).read_bytes() for name in
            ('issuer.json','new-issuer.json','authority.json','successor.json')]
        self.certificate = rotation.issue_rotation(self.path,*self.inputs,signing_key=self.old_key,
            issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z',**self.options)
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def apply(self, certificate=None, **extra):
        data=self.certificate if certificate is None else certificate
        options=dict(self.options,expected_certificate_sha256=state.digest(data));options.update(extra)
        return rotation.rotate_issuer(self.path,*self.inputs,data,**options)

    def signed_change(self, **changes):
        value=json.loads(self.certificate);value.update(changes)
        value['signature_b64']=base64.b64encode(self.old_key.sign(rotation._message(value)).signature).decode()
        return _canonical(value)

    def test_native_cli_rotation_new_key_advance_and_full_source_review(self):
        result=demo.exercise()
        self.assertEqual(result['selected_sequence'],3)
        self.assertEqual((result['group_count'],result['unresolved_component_count']),(6,1))
        self.assertTrue(result['old_handover_replay_rejected'])
        self.assertFalse(result['global_latest_verified'])

    def test_verify_leaves_state_unchanged_and_apply_matches_selected_proposal(self):
        original=self.path.read_bytes();proof=self.apply()
        self.assertFalse(proof['state_replaced']);self.assertEqual(self.path.read_bytes(),original)
        applied=self.apply(apply=True)
        self.assertEqual(state.digest(self.path.read_bytes()),proof['proposed_state_sha256'])
        self.assertEqual(applied['sequence'],2)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode),0o600)
        value=json.loads(self.path.read_bytes())
        self.assertEqual(value['previous_state_sha256'],self.options['expected_state_sha256'])
        self.assertEqual(value['issuer_sha256'],self.options['expected_new_issuer_sha256'])
        # Existing same-issuer selection cannot continue with the retired local root.
        with self.assertRaises(ValueError):
            state._snapshot(self.path,applied['proposed_state_sha256'],self.inputs[0],
                {k:self.options[k] for k in ('scope','namespace','audience','at')} |
                {'expected_issuer_sha256':self.options['expected_old_issuer_sha256']})
        with self.assertRaises(ValueError):self.apply(apply=True)

    def test_every_input_pin_precedes_parsing_and_state_loading(self):
        for key in ('expected_old_issuer_sha256','expected_new_issuer_sha256','expected_authority_sha256',
                    'expected_update_sha256','expected_certificate_sha256'):
            with patch.object(state,'_snapshot',side_effect=AssertionError('must not load state')):
                with self.assertRaises(ValueError):self.apply(**{key:'0'*64})
        with patch.object(state,'_parse',side_effect=AssertionError('must not parse')):
            with self.assertRaises(ValueError):self.apply(expected_state_sha256='0'*64)

    def test_signed_wrong_context_purpose_bindings_and_types_reject(self):
        for change in (dict(purpose='lab-asset-source-policy-update-v1'),dict(schema_version=True),
                dict(audience='other-reviewer'),dict(scope='owned'),dict(namespace='other-assets'),
                dict(previous_state_sha256='0'*64),dict(previous_update_sha256='0'*64),
                dict(new_update_sha256='0'*64),dict(old_issuer_sha256='0'*64),dict(new_issuer_sha256='0'*64),
                dict(old_key_id='other-issuer'),dict(new_key_id='other-issuer'),dict(extra='field')):
            with self.subTest(change=change),self.assertRaises(ValueError):self.apply(self.signed_change(**change))

    def test_bad_signatures_wrong_signer_and_noncanonical_encoding_reject(self):
        for signature in (base64.b64encode(b'\0'*64).decode(),'invalid',True):
            value=json.loads(self.certificate);value['signature_b64']=signature
            with self.assertRaises(ValueError):self.apply(_canonical(value))
        with self.assertRaises(ValueError):
            rotation.issue_rotation(self.path,*self.inputs,signing_key=self.new_key,
                issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z',**self.options)
        successor=json.loads(self.inputs[3]);successor['signature_b64']=base64.b64encode(b'\0'*64).decode()
        self.inputs[3]=_canonical(successor);self.options['expected_update_sha256']=state.digest(self.inputs[3])
        with self.assertRaises(ValueError):self.apply()

    def test_wrong_successor_and_same_key_reenrollment_reject(self):
        original=self.inputs[3]
        for sequence,previous in ((3,json.loads(original)['previous_update_sha256']),(2,'0'*64)):
            value=json.loads(original);value.update(sequence=sequence,previous_update_sha256=previous)
            value['signature_b64']=base64.b64encode(self.new_key.sign(state._message(value)).signature).decode()
            self.inputs[3]=_canonical(value);self.options['expected_update_sha256']=state.digest(self.inputs[3])
            with self.assertRaises(ValueError):self.apply()
        self.inputs[1]=self.inputs[0];self.options['expected_new_issuer_sha256']=state.digest(self.inputs[1])
        with self.assertRaises(ValueError):self.apply()

    def test_expired_head_can_handover_but_certificate_must_be_current(self):
        # The initial head expires at00:31; the old issuer itself remains active.
        context={k:self.options[k] for k in ('scope','namespace','audience')}
        update=state.issue_update(self.inputs[2],self.inputs[1],**context,at='2026-11-17T00:32:00Z',
            expected_issuer_sha256=self.options['expected_new_issuer_sha256'],
            expected_authority_sha256=self.options['expected_authority_sha256'],signing_key=self.new_key,
            sequence=2,previous_update_sha256=json.loads(self.inputs[3])['previous_update_sha256'],
            issued_at='2026-11-17T00:32:00Z',expires_at='2026-11-17T01:00:00Z')
        self.inputs[3]=update;self.options.update(at='2026-11-17T00:32:00Z',expected_update_sha256=state.digest(update))
        certificate=rotation.issue_rotation(self.path,*self.inputs,signing_key=self.old_key,
            issued_at='2026-11-17T00:32:00Z',expires_at='2026-11-17T00:40:00Z',**self.options)
        self.assertEqual(self.apply(certificate,apply=True)['sequence'],2)
        # Verify against the retained predecessor, not the newly selected state.
        with self.assertRaises(ValueError):
            rotation.rotate_issuer(self.root/'prior-state.json',*self.inputs,certificate,
                expected_certificate_sha256=state.digest(certificate),
                **dict(self.options,at='2026-11-17T00:40:00Z'))

    def test_certificate_window_and_invalid_input_bounds_reject(self):
        for change in (dict(issued_at='2026-11-17T00:03:00Z'),dict(expires_at='2026-11-17T00:02:00Z'),
                       dict(expires_at='2026-11-17T02:00:00Z'),dict(issued_at='2026-11-17T00:01:00')):
            with self.assertRaises(ValueError):self.apply(self.signed_change(**change))
        for data in (b'{"a":1,"a":2}',b' '*(rotation.CERTIFICATE_LIMIT+1)):
            with self.assertRaises(ValueError):self.apply(data)
        with self.assertRaises(ValueError):self.apply(apply=1)

    def test_expired_old_issuer_cannot_authorize_even_a_current_new_key_update(self):
        newer=json.loads(self.inputs[1]);newer['not_after']='2026-11-19T00:00:00Z'
        self.inputs[1]=_canonical(newer);self.options['expected_new_issuer_sha256']=state.digest(self.inputs[1])
        self.options['at']='2026-11-18T00:01:00Z'
        context={key:self.options[key] for key in ('scope','namespace','audience','at')}
        self.inputs[3]=state.issue_update(self.inputs[2],self.inputs[1],**context,
            expected_issuer_sha256=self.options['expected_new_issuer_sha256'],
            expected_authority_sha256=self.options['expected_authority_sha256'],signing_key=self.new_key,
            sequence=2,previous_update_sha256=json.loads(self.inputs[3])['previous_update_sha256'],
            issued_at='2026-11-18T00:01:00Z',expires_at='2026-11-18T00:31:00Z')
        self.options['expected_update_sha256']=state.digest(self.inputs[3])
        with self.assertRaises(ValueError):
            rotation.issue_rotation(self.path,*self.inputs,signing_key=self.old_key,
                issued_at='2026-11-18T00:01:00Z',expires_at='2026-11-18T00:31:00Z',**self.options)

    def test_failed_replace_and_stale_or_unsafe_state_preserve_old_file(self):
        original=self.path.read_bytes()
        with patch.object(state.os,'replace',side_effect=OSError('synthetic failure')):
            with self.assertRaises(OSError):self.apply(apply=True)
        self.assertEqual(self.path.read_bytes(),original)
        self.assertEqual(list(self.root.glob('.policy-*')),[])
        with self.assertRaises(ValueError):self.apply(apply=True,expected_state_sha256='0'*64)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):self.apply(apply=True)
        self.path.chmod(0o600)
        actual=self.root/'real-state';self.path.rename(actual);self.path.symlink_to(actual)
        with self.assertRaises(OSError):self.apply(apply=True)
        self.assertEqual(actual.read_bytes(),original)

    def command(self, name):
        common=[name,'--state',str(self.path),'--old-issuer',str(self.root/'issuer.json'),
            '--new-issuer',str(self.root/'new-issuer.json'),'--authority',str(self.root/'authority.json'),
            '--update',str(self.root/'successor.json')]
        for key,value in self.options.items():common+=['--'+key.replace('_','-'),value]
        return common

    def test_two_native_rotation_processes_have_one_winner(self):
        certificate=self.root/'handover.json';certificate.write_bytes(self.certificate)
        args=self.command('rotate')+['--certificate',str(certificate),
            '--expected-certificate-sha256',state.digest(self.certificate)]
        processes=[subprocess.Popen([sys.executable,str(ROOT/'source_issuer_rotation.py'),*args],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(2)]
        self.addCleanup(lambda:[p.kill() for p in processes if p.poll() is None])
        results=[p.communicate(timeout=20) for p in processes]
        self.assertEqual(sorted(p.returncode for p in processes),[0,2])
        self.assertEqual(sum('source_issuer_rotated' in out for out,_ in results),1)

    def test_issue_cli_wrong_pin_never_loads_seed_and_output_is_private_exclusive(self):
        output=self.root/'handover.json'
        args=self.command('issue')+['--seed-file',str(self.root/'issuer-seed'),
            '--issued-at','2026-11-17T00:01:00Z','--expires-at','2026-11-17T00:31:00Z','--output',str(output)]
        invalid=list(args);invalid[invalid.index('--expected-new-issuer-sha256')+1]='0'*64
        with patch.object(rotation,'_seed',side_effect=AssertionError('must not read seed')):
            with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(rotation.main(invalid),2)
        self.assertFalse(output.exists())
        with redirect_stdout(StringIO()):self.assertEqual(rotation.main(args),0)
        original=output.read_bytes();self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o600)
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(rotation.main(args),2)
        self.assertEqual(output.read_bytes(),original)


if __name__=='__main__':unittest.main()
