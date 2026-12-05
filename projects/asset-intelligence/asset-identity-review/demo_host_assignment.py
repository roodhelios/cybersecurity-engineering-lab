"""Retain and transfer one exact review assignment using native ephemeral evidence."""

import base64
import json
from pathlib import Path
import tempfile

import host_responsibility as owners
from host_assignment import HostAssignments, ZERO
from asset_review import _canonical
from demo_host_responsibility import prepare_fixture


def successor(inputs, settings, policy, group, *, owner_id='response-team', key_id='response-reviewer'):
    SigningKey,_,_ = owners.auth._crypto(); key = SigningKey.generate()
    value = json.loads(policy); grant = value['grants'][0]
    grant.update(owner_id=owner_id,key_id=key_id,
                 public_key_b64=base64.b64encode(key.verify_key.encode()).decode('ascii'))
    raw = _canonical(value)
    claim = owners.create_claim(inputs,settings,raw,expected_policy_sha256=owners._sha(raw),
        audience='host-triage',group_id=group['group_id'],signing_key=key,
        issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
    return raw, _canonical(dict(schema_version=1,claims=[claim]))


def exercise():
    with tempfile.TemporaryDirectory(prefix='lab-host-assignment-') as directory:
        root = Path(directory)
        inputs,settings,policy,key,group,_,_ = prepare_fixture(root)
        claim = owners.create_claim(inputs,settings,policy,expected_policy_sha256=owners._sha(policy),
            audience='host-triage',group_id=group['group_id'],signing_key=key,
            issued_at='2026-11-17T00:01:00Z',expires_at='2026-11-17T00:31:00Z')
        claims = _canonical(dict(schema_version=1,claims=[claim]))
        path = root/'assignments.sqlite'; HostAssignments.create(path)

        def apply(policy, claims, revision, pin):
            return HostAssignments(path).apply(inputs,settings,policy,claims,
                expected_policy_sha256=owners._sha(policy),expected_claims_sha256=owners._sha(claims),
                audience='host-triage',group_id=group['group_id'],expected_revision=revision,
                expected_assignment_sha256=pin)

        first = apply(policy,claims,0,ZERO)
        retried = apply(policy,claims,0,ZERO)
        next_policy,next_claims = successor(inputs,settings,policy,group)
        second = apply(next_policy,next_claims,1,first['assignment_sha256'])
        try: apply(policy,claims,0,ZERO)
        except ValueError: pass
        else: raise ValueError('stale assignment predecessor was accepted')
        state = HostAssignments(path).inspect()
        if (retried['inserted'] or state['event_count'] != 2 or len(state['assignments']) != 1 or
                state['assignments'][0]['record']['owner_id'] != 'response-team'):
            raise ValueError('host assignment exercise did not reproduce')
    return dict(status='host_assignment_exercise_passed',event_count=2,assignment_count=1,
        retained_revision=second['revision'],idempotent_retry=True,stale_predecessor_rejected=True,
        group_count=second['group_count'],pending_or_blocked_group_count=second['pending_or_blocked_group_count'],
        owner_release_verified=False,global_exclusivity_verified=False,
        asset_ownership_verified=False,remediation_performed=False,temporary_keys_only=True)


if __name__ == '__main__': print(json.dumps(exercise(),sort_keys=True))
