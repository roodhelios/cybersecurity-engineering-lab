"""Native consent verification and compatibility boundaries for host transfers."""

import base64
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT))
import host_responsibility as owners
import host_assignment as legacy
import host_transfer as transfer
from asset_review import _canonical
from demo_host_responsibility import prepare_fixture
from demo_host_assignment import successor


class HostTransferTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs,self.settings,self.policy,self.key,self.group,_,_ = prepare_fixture(self.root)
        self.store = transfer.ConsentedHostAssignments.create(self.root/'consented.sqlite')
        claim = owners.create_claim(self.inputs,self.settings,self.policy,
            expected_policy_sha256=owners._sha(self.policy),audience='host-triage',group_id=self.group['group_id'],
            signing_key=self.key,issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
        self.claims = _canonical(dict(schema_version=1,claims=[claim]))
        self.first = self.apply(self.policy,self.claims,0,legacy.ZERO)
        self.previous = self.store.inspect()['assignments'][0]['record']
        self.next_policy,self.next_claims = successor(self.inputs,self.settings,self.policy,self.group)
        self.options = self.options_for(self.next_policy,self.next_claims,1,self.first['assignment_sha256'])
        self.candidate,_ = self.store.candidate(self.inputs,self.settings,self.next_policy,self.next_claims,**self.options)
        self.raw = transfer.create_authorization(self.policy,self.previous,self.candidate,self.settings,
            signing_key=self.key,issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
        self.guard = patch('socket.socket',side_effect=AssertionError('network forbidden'))
        self.guard.start(); self.addCleanup(self.guard.stop)

    def options_for(self,policy,claims,revision,pin):
        return dict(group_id=self.group['group_id'],expected_revision=revision,expected_assignment_sha256=pin,
            expected_policy_sha256=owners._sha(policy),expected_claims_sha256=owners._sha(claims),audience='host-triage')

    def apply(self,policy,claims,revision,pin,authorization=None):
        return self.store.apply(self.inputs,self.settings,policy,claims,authorization=authorization,
                                **self.options_for(policy,claims,revision,pin))

    def authorize(self,raw=None,policy=None,pin=None):
        raw = self.raw if raw is None else raw
        return (self.policy if policy is None else policy, raw, owners._sha(raw) if pin is None else pin)

    def finish(self,authorization):
        return self.store.apply(self.inputs,self.settings,self.next_policy,self.next_claims,
                                authorization=authorization,**self.options)

    def test_native_transfer_reopen_and_retry(self):
        self.assertFalse(self.first['owner_release_verified'])
        result = self.finish(self.authorize())
        self.assertTrue(result['owner_release_verified']); self.assertFalse(self.finish(self.authorize())['inserted'])
        state = transfer.ConsentedHostAssignments(self.store.path).inspect()
        self.assertEqual(state['event_count'],2)
        self.assertEqual(state['assignments'][0]['record']['transfer_authorization_sha256'],owners._sha(self.raw))
        self.assertFalse(state['historical_signatures_reverified'])

    def test_missing_consent_and_wrong_byte_pins_preserve_database(self):
        before = self.store.path.read_bytes()
        for auth in (None,self.authorize(pin='1'*64),self.authorize(policy=self.policy+b' ')):
            with self.subTest(auth_present=auth is not None),self.assertRaises(ValueError): self.finish(auth)
        self.assertEqual(self.store.path.read_bytes(),before)

    def test_every_signed_field_tamper_wrong_domain_and_unknown_field_reject(self):
        before = self.store.path.read_bytes()
        for field in ('purpose','predecessor_sha256','successor_sha256','policy_sha256','owner_id','key_id',
                      'issued_at','expires_at','signature_b64'):
            value = json.loads(self.raw); value[field] = 'changed'
            with self.subTest(field=field),self.assertRaises(ValueError): self.finish(self.authorize(_canonical(value)))
        value = json.loads(self.raw); value['schema_version'] = True
        with self.assertRaises(ValueError): self.finish(self.authorize(_canonical(value)))
        value = json.loads(self.raw); value['extra'] = 'not permitted'
        with self.assertRaises(ValueError): self.finish(self.authorize(_canonical(value)))
        value = json.loads(self.raw)
        value['signature_b64'] = base64.b64encode(self.key.sign(owners.DOMAIN +
            _canonical({k:v for k,v in value.items() if k != 'signature_b64'})).signature).decode()
        with self.assertRaises(ValueError): self.finish(self.authorize(_canonical(value)))
        self.assertEqual(self.store.path.read_bytes(),before)

    def test_valid_signature_for_changed_successor_or_expired_consent_rejects(self):
        # Re-sign changed claims, so this tests bindings and time rather than only signature failure.
        for field,value in (('successor_sha256','1'*64),('predecessor_sha256','2'*64),
                            ('expires_at',self.settings['at'])):
            document = json.loads(self.raw); document[field] = value
            document['signature_b64'] = base64.b64encode(self.key.sign(transfer._message(document)).signature).decode()
            with self.subTest(field=field),self.assertRaises(ValueError): self.finish(self.authorize(_canonical(document)))
        altered = dict(self.candidate,owner_id='another-team')
        raw = transfer.create_authorization(self.policy,self.previous,altered,self.settings,signing_key=self.key,
            issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
        with self.assertRaises(ValueError): self.finish(self.authorize(raw))

    def test_old_owner_enrollment_status_and_signer_checked(self):
        SigningKey,_,_ = owners.auth._crypto()
        with self.assertRaises(ValueError): transfer.create_authorization(self.policy,self.previous,self.candidate,
            self.settings,signing_key=SigningKey.generate(),issued_at='2026-11-17T00:01:00Z',
            expires_at='2026-11-17T00:31:00Z')
        policy = json.loads(self.policy); policy['grants'][0]['status'] = 'revoked'; raw = _canonical(policy)
        previous = dict(self.previous,policy_sha256=owners._sha(raw))
        candidate = dict(self.candidate,predecessor_sha256=owners._digest(previous))
        with self.assertRaises(ValueError): transfer.create_authorization(raw,previous,candidate,self.settings,
            signing_key=self.key,issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')

    def test_stale_authorization_and_profile_downgrade_reject(self):
        self.finish(self.authorize())
        with self.assertRaises(ValueError): self.apply(self.policy,self.claims,0,legacy.ZERO)
        with self.assertRaises(ValueError): legacy.HostAssignments(self.store.path).inspect()
        old = legacy.HostAssignments.create(self.root/'legacy.sqlite')
        with self.assertRaises(ValueError): transfer.ConsentedHostAssignments(old.path).inspect()

    def test_consent_hash_is_checked_in_retained_history(self):
        self.finish(self.authorize())
        with sqlite3.connect(self.store.path) as c:
            raw = c.execute('SELECT record_json FROM assignment_event WHERE sequence=2').fetchone()[0]
            value = json.loads(raw); value['transfer_authorization_sha256'] = legacy.ZERO
            c.execute('UPDATE assignment_event SET record_json=?,assignment_sha256=? WHERE sequence=2',
                      (_canonical(value).decode(),owners._digest(value)))
        with self.assertRaises(ValueError): self.store.inspect()

    def test_complete_native_exercise(self):
        self.assertEqual(transfer.exercise()['status'],'host_transfer_exercise_passed')

    def test_native_failed_insert_preserves_consented_predecessor(self):
        connect = sqlite3.connect; before = self.store.path.read_bytes()
        def denied(*args,**kwargs):
            connection = connect(*args,**kwargs)
            connection.set_authorizer(lambda action,*unused: sqlite3.SQLITE_DENY
                if action == sqlite3.SQLITE_INSERT else sqlite3.SQLITE_OK)
            return connection
        with patch.object(legacy.sqlite3,'connect',side_effect=denied):
            with self.assertRaises(sqlite3.DatabaseError): self.finish(self.authorize())
        self.assertEqual(self.store.path.read_bytes(),before)

    def test_native_competing_consented_transfers_have_one_winner(self):
        code = '''import base64,json,sys
sys.path.insert(0,sys.argv[1])
from host_transfer import ConsentedHostAssignments
d=json.load(sys.stdin)
inputs=([base64.b64decode(x) for x in d['sources']],*(base64.b64decode(x) for x in d['context']))
try:ConsentedHostAssignments(d['path']).apply(inputs,d['settings'],base64.b64decode(d['policy']),
 base64.b64decode(d['claims']),authorization=(base64.b64decode(d['old_policy']),base64.b64decode(d['consent']),
 d['consent_pin']),**d['options'])
except ValueError:sys.exit(2)
'''
        alternatives = [(self.next_policy,self.next_claims),successor(self.inputs,self.settings,self.policy,
            self.group,owner_id='another-team',key_id='another-reviewer')]
        children = []
        for policy,claims in alternatives:
            options = self.options_for(policy,claims,1,self.first['assignment_sha256'])
            candidate,_ = self.store.candidate(self.inputs,self.settings,policy,claims,**options)
            consent = transfer.create_authorization(self.policy,self.previous,candidate,self.settings,
                signing_key=self.key,issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
            encoded = lambda raw: base64.b64encode(raw).decode()
            payload = dict(path=str(self.store.path),settings=self.settings,
                sources=[encoded(x) for x in self.inputs[0]],context=[encoded(x) for x in self.inputs[1:]],
                policy=encoded(policy),claims=encoded(claims),old_policy=encoded(self.policy),
                consent=encoded(consent),consent_pin=owners._sha(consent),options=options)
            child = subprocess.Popen([sys.executable,'-c',code,str(ROOT)],stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            child.stdin.write(json.dumps(payload)); child.stdin.close(); child.stdin=None; children.append(child)
        for child in children:
            _,errors = child.communicate(timeout=15); self.assertEqual(errors,'')
        self.assertEqual(sorted(child.returncode for child in children),[0,2])
        self.assertEqual(self.store.inspect()['event_count'],2)


if __name__ == '__main__': unittest.main()
