"""Native ephemeral source/owner signatures, full source reproduction, no network."""

import base64
from contextlib import redirect_stderr,redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import host_responsibility as owners
from asset_review import _canonical
from demo_host_responsibility import prepare_fixture,exercise


class ResponsibilityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        (self.inputs,self.settings,self.policy,self.key,self.group,
         self.originals,self.context)=prepare_fixture(self.root)
        self.options=dict(expected_policy_sha256=owners._sha(self.policy),audience='host-triage')
        self.claim=self.create()
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start();self.addCleanup(guard.stop)

    def create(self,**changes):
        return owners.create_claim(self.inputs,self.settings,self.policy,**(self.options|dict(
            group_id=self.group['group_id'],signing_key=self.key,issued_at='2026-11-17T00:01:00Z',
            expires_at='2026-11-17T00:31:00Z')|changes))

    def review(self,claims=None,policy=None,**changes):
        claims=[self.claim] if claims is None else claims
        raw=_canonical(dict(schema_version=1,claims=claims));policy=self.policy if policy is None else policy
        return owners.review(self.inputs,self.settings,policy,raw,**(self.options|dict(
            expected_policy_sha256=owners._sha(policy),expected_claims_sha256=owners._sha(raw))|changes))

    def test_roster_covers_all_groups_without_resolving_conflicts(self):
        result=self.review()
        self.assertEqual(result['accepted_group_count'],1)
        self.assertEqual(result['pending_or_blocked_group_count'],5)
        self.assertEqual(sum(g['state']=='blocked_identity_conflict' for g in result['groups']),2)
        accepted=next(g for g in result['groups'] if g['owner_id'])
        self.assertEqual(accepted['owner_id'],'platform-team')
        self.assertFalse(result['asset_ownership_verified']);self.assertFalse(result['exclusive_assignment_verified'])
        self.assertEqual(self.review([])['accepted_group_count'],0)
        self.assertEqual(len(self.review([])['groups']),6)

    def test_wrong_key_tampering_and_signature_purpose_fail(self):
        SigningKey,_,_=owners.auth._crypto()
        with self.assertRaises(ValueError):self.create(signing_key=SigningKey.generate())
        for field,value in [('owner_id','other-team'),('group_sha256','a'*64),
                            ('purpose',owners.auth.PURPOSE),('audience','other-review')]:
            claim=dict(self.claim);claim[field]=value
            claim['signature_b64']=base64.b64encode(self.key.sign(owners._message(claim)).signature).decode()
            with self.subTest(field=field),self.assertRaises(ValueError):self.review([claim])
        claim=dict(self.claim);claim['signature_b64']=base64.b64encode(b'\0'*64).decode()
        with self.assertRaises(ValueError):self.review([claim])
        claim=dict(self.claim);claim['signature_b64']=base64.b64encode(
            self.key.sign(owners.auth.DOMAIN+_canonical({k:v for k,v in claim.items() if k!='signature_b64'})).signature).decode()
        with self.assertRaises(ValueError):self.review([claim])

    def test_expiry_future_issuance_and_excess_validity_reject(self):
        for changed in (dict(expires_at=self.settings['at']),dict(issued_at='2026-11-17T00:03:00Z'),
                        dict(expires_at='2026-11-17T02:00:00Z')):
            with self.subTest(changed=changed),self.assertRaises(ValueError):self.create(**changed)

    def test_revoked_and_wrong_review_policies_reject(self):
        for field,value in [('source_review_sha256','0'*64),('scope','owned'),('audience','other'),
                            ('maximum_validity_seconds',True)]:
            policy=json.loads(self.policy);policy[field]=value
            with self.assertRaises(ValueError):self.review(policy=_canonical(policy))
        policy=json.loads(self.policy);policy['grants'][0]['status']='revoked'
        with self.assertRaises(ValueError):self.review(policy=_canonical(policy))

    def test_conflict_unmatched_and_unknown_groups_cannot_be_granted(self):
        preview=owners.inspect(self.inputs,self.settings)
        for group in preview['groups']:
            if group['state']=='pending_owner_acceptance':continue
            policy=json.loads(self.policy);grant=policy['grants'][0]
            grant['group_id']=group['group_id'];grant['group_sha256']=group['group_sha256']
            with self.assertRaises(ValueError):self.review([],policy=_canonical(policy))
        with self.assertRaises(ValueError):self.create(group_id='a'*64)

    def test_original_change_fails_native_source_pin_and_signature_review(self):
        originals=[self.inputs[0][0]+b'\n',self.inputs[0][1]]
        with self.assertRaises(ValueError):owners.inspect((originals,*self.inputs[1:]),self.settings)

    def test_policy_and_bundle_pins_precede_native_review(self):
        raw=_canonical(dict(schema_version=1,claims=[self.claim]))
        for options in (self.options|dict(expected_policy_sha256='0'*64,
                expected_claims_sha256=owners._sha(raw)),self.options|dict(expected_claims_sha256='0'*64)):
            with patch.object(owners,'inspect',side_effect=AssertionError('reviewed early')):
                with self.assertRaises(ValueError):owners.review(self.inputs,self.settings,self.policy,raw,**options)

    def test_duplicate_claim_grant_and_unknown_claim_fields_reject(self):
        with self.assertRaises(ValueError):self.review([self.claim,self.claim])
        policy=json.loads(self.policy);policy['grants']*=2
        with self.assertRaises(ValueError):self.review([],policy=_canonical(policy))
        claim=dict(self.claim);claim['extra']='not allowed'
        with self.assertRaises(ValueError):self.review([claim])

    def test_missing_revoked_and_not_yet_active_grants_remain_explicit(self):
        policy=json.loads(self.policy);policy['grants']=[]
        result=self.review([],policy=_canonical(policy))
        self.assertEqual(sum(g['state']=='pending_owner_enrollment' for g in result['groups']),1)
        for field,value in [('status','revoked'),('not_before','2026-11-17T00:03:00Z')]:
            policy=json.loads(self.policy);policy['grants'][0][field]=value
            raw=_canonical(policy)
            result=self.review([],policy=raw)
            self.assertEqual(sum(g['state']=='blocked_owner_grant_inactive' for g in result['groups']),1)
            with self.assertRaises(ValueError):
                owners.create_claim(self.inputs,self.settings,raw,
                    **(self.options|dict(expected_policy_sha256=owners._sha(raw))),
                    group_id=self.group['group_id'],signing_key=self.key,
                    issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')

    def test_complete_recipient_replay_rejects_repinned_state_edits(self):
        result=self.review();report=_canonical(result)
        bundle=_canonical(dict(schema_version=1,claims=[self.claim]))
        options=self.options|dict(expected_claims_sha256=owners._sha(bundle))
        self.assertEqual(owners.verify(report,self.inputs,self.settings,self.policy,bundle,
            expected_report_sha256=owners._sha(report),**options)['accepted_group_count'],1)
        result['groups'][0]['state']='accepted_review_responsibility';result['accepted_group_count']=6
        report=_canonical(result)
        with self.assertRaises(ValueError):owners.verify(report,self.inputs,self.settings,self.policy,bundle,
            expected_report_sha256=owners._sha(report),**options)

    def test_byte_bounds_and_duplicate_json_reject_without_output(self):
        with self.assertRaises(ValueError):self.review(policy=b' '*(owners.POLICY_LIMIT+1))
        policy=self.policy.replace(b'"schema_version":1',b'"schema_version":1,"schema_version":1')
        with self.assertRaises(ValueError):self.review([],policy=policy)
        raw=b' '*(owners.CLAIMS_LIMIT+1)
        with self.assertRaises(ValueError):owners.review(self.inputs,self.settings,self.policy,raw,
            expected_claims_sha256=owners._sha(raw),**self.options)

    def test_cli_inspect_no_overwrite_and_bad_policy_before_seed(self):
        output=self.root/'candidates.json'
        args=['inspect',*self.originals,*self.context,'--output',str(output)]
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(owners.main(args),0);before=output.read_bytes()
            self.assertEqual(owners.main(args),2)
        self.assertEqual(output.read_bytes(),before);self.assertEqual(output.stat().st_mode&0o777,0o600)
        args=['claim',*self.originals,*self.context,'--output',str(self.root/'claim.json'),
            '--policy',str(self.root/'owners.json'),'--expected-policy-sha256','0'*64,
            '--audience','host-triage','--group-id',self.group['group_id'],
            '--issued-at','2026-11-17T00:01:00Z','--expires-at','2026-11-17T00:31:00Z',
            '--seed-file',str(self.root/'owner.seed')]
        with patch.object(owners,'_seed',side_effect=AssertionError('seed read early')):
            with redirect_stdout(StringIO()) as stdout,redirect_stderr(StringIO()) as stderr:
                self.assertEqual(owners.main(args),2)
        self.assertEqual(stdout.getvalue(),'');self.assertNotIn(str(self.root),stderr.getvalue())

    def test_documented_complete_cli_exercise(self):
        result=exercise();self.assertEqual(result['accepted_group_count'],1)
        self.assertEqual(result['unresolved_group_count'],2)
        self.assertTrue(result['received_report_reproduced'])


if __name__=='__main__':unittest.main()
