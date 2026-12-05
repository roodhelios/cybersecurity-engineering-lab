"""Native assignment persistence, operator transfer and local race boundaries."""

import base64
from contextlib import redirect_stderr,redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT))
import host_responsibility as owners
import host_assignment as journal
from asset_review import _canonical
from demo_host_responsibility import prepare_fixture
from demo_host_assignment import successor,exercise


class HostAssignmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs,self.settings,self.policy,self.key,self.group,self.originals,self.context = prepare_fixture(self.root)
        claim = owners.create_claim(self.inputs,self.settings,self.policy,
            expected_policy_sha256=owners._sha(self.policy),audience='host-triage',group_id=self.group['group_id'],
            signing_key=self.key,issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
        self.claims = _canonical(dict(schema_version=1,claims=[claim]))
        self.path = self.root/'journal.sqlite'; journal.HostAssignments.create(self.path)
        guard = patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start(); self.addCleanup(guard.stop)

    def apply(self, policy=None, claims=None, revision=0, pin=journal.ZERO, **changes):
        policy = self.policy if policy is None else policy; claims = self.claims if claims is None else claims
        return journal.HostAssignments(self.path).apply(self.inputs,self.settings,policy,claims,
            **(dict(expected_policy_sha256=owners._sha(policy),expected_claims_sha256=owners._sha(claims),
                audience='host-triage',group_id=self.group['group_id'],expected_revision=revision,
                expected_assignment_sha256=pin) | changes))

    def test_reopen_transfer_and_exact_retry(self):
        first = self.apply(); self.assertFalse(self.apply()['inserted'])
        policy,claims = successor(self.inputs,self.settings,self.policy,self.group)
        second = self.apply(policy,claims,1,first['assignment_sha256'])
        self.assertFalse(self.apply(policy,claims,1,first['assignment_sha256'])['inserted'])
        state = journal.HostAssignments(self.path).inspect()
        self.assertEqual(state['event_count'],2); self.assertEqual(len(state['assignments']),1)
        self.assertEqual(state['assignments'][0]['record']['owner_id'],'response-team')
        self.assertEqual(second['pending_or_blocked_group_count'],5)
        self.assertFalse(second['owner_release_verified'])

    def test_stale_revision_pin_and_silent_same_owner_update_reject(self):
        first = self.apply(); before = self.path.read_bytes()
        policy,claims = successor(self.inputs,self.settings,self.policy,self.group)
        for revision,pin in ((0,journal.ZERO),(1,'1'*64),(True,first['assignment_sha256'])):
            with self.assertRaises(ValueError): self.apply(policy,claims,revision,pin)
        claim = json.loads(self.claims)['claims'][0]
        newer = owners.create_claim(self.inputs,self.settings,self.policy,
            expected_policy_sha256=owners._sha(self.policy),audience='host-triage',group_id=self.group['group_id'],
            signing_key=self.key,issued_at=claim['issued_at'],expires_at='2026-11-17T00:30:00Z')
        raw = _canonical(dict(schema_version=1,claims=[newer]))
        with self.assertRaises(ValueError): self.apply(claims=raw,revision=1,pin=first['assignment_sha256'])
        self.assertEqual(self.path.read_bytes(),before)

    def test_full_source_and_owner_verification_before_sqlite_open(self):
        with patch.object(journal.HostAssignments,'_connection',side_effect=AssertionError('opened early')):
            with self.assertRaises(ValueError): self.apply(expected_policy_sha256='0'*64)
            raw = self.claims.replace(b'platform-team',b'unknown-team')
            with self.assertRaises(ValueError): self.apply(claims=raw)
            bad = ([self.inputs[0][0]+b' ',self.inputs[0][1]],*self.inputs[1:])
            with self.assertRaises(ValueError): journal.HostAssignments(self.path).apply(
                bad,self.settings,self.policy,self.claims,group_id=self.group['group_id'],expected_revision=0,
                expected_assignment_sha256=journal.ZERO,expected_policy_sha256=owners._sha(self.policy),
                expected_claims_sha256=owners._sha(self.claims),audience='host-triage')

    def test_pending_or_conflicting_group_never_becomes_assignment(self):
        before = self.path.read_bytes()
        for row in owners.inspect(self.inputs,self.settings)['groups']:
            if row['group_id'] == self.group['group_id']: continue
            with self.assertRaises(ValueError): self.apply(group_id=row['group_id'])
        with self.assertRaises(ValueError): self.apply(claims=_canonical(dict(schema_version=1,claims=[])))
        self.assertEqual(before,self.path.read_bytes())

    def test_invalid_history_and_hidden_user_table_reject(self):
        self.apply()
        with sqlite3.connect(self.path) as c: c.execute("UPDATE assignment_event SET assignment_sha256=?",('1'*64,))
        with self.assertRaises(ValueError): journal.HostAssignments(self.path).inspect()
        with sqlite3.connect(self.path) as c: c.execute('CREATE TABLE sqliteExtra(value)')
        with self.assertRaises(ValueError): journal.HostAssignments(self.path).inspect()

    def test_rollback_and_cloned_store_limits_are_explicit(self):
        empty = self.path.read_bytes(); self.apply(); self.path.write_bytes(empty)
        self.assertTrue(self.apply()['inserted'])
        self.assertFalse(journal.HostAssignments(self.path).inspect()['storage_rollback_protection'])
        clone = self.root/'clone.sqlite'; clone.write_bytes(empty); clone.chmod(0o600)
        self.path = clone
        self.assertTrue(self.apply()['inserted'])
        self.assertFalse(journal.HostAssignments(clone).inspect()['global_exclusivity_verified'])

    def test_private_modes_existing_paths_and_sidecars_preserved(self):
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
        with self.assertRaises(ValueError): journal.HostAssignments.create(self.path)
        fresh = self.root/'fresh.sqlite'; sidecar = Path(str(fresh)+'-wal'); sidecar.write_bytes(b'preserve')
        with self.assertRaises(ValueError): journal.HostAssignments.create(fresh)
        self.assertEqual(sidecar.read_bytes(),b'preserve'); self.assertFalse(fresh.exists())
        self.path.chmod(0o644)
        with self.assertRaises(ValueError): journal.HostAssignments(self.path)
        self.path.chmod(0o600); link = self.root/'link.sqlite'; link.symlink_to(self.path)
        with self.assertRaises(ValueError): journal.HostAssignments(link)
        hard = self.root/'hard.sqlite'; os.link(self.path,hard)
        with self.assertRaises(ValueError): journal.HostAssignments(self.path)

    def test_native_write_failure_does_not_record_assignment(self):
        connect = sqlite3.connect
        def denied(*args,**kwargs):
            c = connect(*args,**kwargs)
            c.set_authorizer(lambda action,*unused: sqlite3.SQLITE_DENY if action==sqlite3.SQLITE_INSERT else sqlite3.SQLITE_OK)
            return c
        with patch.object(journal.sqlite3,'connect',side_effect=denied):
            with self.assertRaises(sqlite3.DatabaseError): self.apply()
        self.assertEqual(journal.HostAssignments(self.path).inspect()['event_count'],0)

    def test_two_processes_competing_for_same_empty_predecessor_have_one_winner(self):
        code = '''import base64,json,sys
sys.path.insert(0,sys.argv[1])
from host_assignment import HostAssignments
d=json.load(sys.stdin)
inputs=([base64.b64decode(x) for x in d['sources']],*(base64.b64decode(x) for x in d['context']))
try:HostAssignments(d['path']).apply(inputs,d['settings'],base64.b64decode(d['policy']),
 base64.b64decode(d['claims']),**d['options'])
except ValueError:sys.exit(2)
'''
        children = []
        for policy,claims in ((self.policy,self.claims),successor(self.inputs,self.settings,self.policy,self.group)):
            payload = dict(path=str(self.path),settings=self.settings,
                sources=[base64.b64encode(x).decode() for x in self.inputs[0]],
                context=[base64.b64encode(x).decode() for x in self.inputs[1:]],
                policy=base64.b64encode(policy).decode(),claims=base64.b64encode(claims).decode(),
                options=dict(group_id=self.group['group_id'],expected_revision=0,expected_assignment_sha256=journal.ZERO,
                    expected_policy_sha256=owners._sha(policy),expected_claims_sha256=owners._sha(claims),audience='host-triage'))
            child = subprocess.Popen([sys.executable,'-c',code,str(ROOT)],stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            child.stdin.write(json.dumps(payload)); child.stdin.close(); child.stdin=None; children.append(child)
        for child in children:
            _,errors = child.communicate(timeout=15); self.assertEqual(errors,'')
        self.assertEqual(sorted(c.returncode for c in children),[0,2])
        self.assertEqual(journal.HostAssignments(self.path).inspect()['event_count'],1)

    def test_cli_init_apply_inspect_and_publication_failure_commits(self):
        fresh = self.root/'cli.sqlite'; output = self.root/'receipt.json'
        (self.root/'acceptances.json').write_bytes(self.claims)
        args = ['apply',str(fresh),*self.originals,*self.context,'--policy',str(self.root/'owners.json'),
            '--expected-policy-sha256',owners._sha(self.policy),'--claims',str(self.root/'acceptances.json'),
            '--expected-claims-sha256',owners._sha(self.claims),'--audience','host-triage',
            '--group-id',self.group['group_id'],'--expected-revision','0',
            '--expected-assignment-sha256',journal.ZERO,'--output',str(output)]
        output.write_bytes(b'preserve')
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(journal.main(['init',str(fresh)]),0)
            self.assertEqual(journal.main(args),2)
        self.assertEqual(output.read_bytes(),b'preserve')
        self.assertEqual(journal.HostAssignments(fresh).inspect()['event_count'],1)
        output.unlink()
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(journal.main(args),0)
            self.assertEqual(journal.main(['inspect',str(fresh),'--output',str(self.root/'heads.json')]),0)
        self.assertFalse(json.loads(output.read_bytes())['inserted'])
        self.assertEqual(output.stat().st_mode & 0o777,0o600)

    def test_complete_temporary_exercise(self):
        self.assertEqual(exercise()['retained_revision'],2)


if __name__ == '__main__': unittest.main()
