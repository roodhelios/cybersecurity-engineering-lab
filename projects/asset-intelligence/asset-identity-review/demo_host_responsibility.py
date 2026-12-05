"""Run source reproduction, owner acceptance and roster replay with temporary keys."""

import base64
from pathlib import Path
import tempfile

import source_auth as auth
import source_claims
import host_responsibility as owners
from asset_review import _canonical
from demo_source_claims import prepare, run


def prepare_fixture(root):
    requirements, common = prepare(root)
    originals = [str(root/name) for name in ('cloud.json','endpoint.json')]
    claims = [str(root/('source-claim-'+str(i)+'.json')) for i in range(2)]
    for i,rule in enumerate(requirements['sources']):
        run(source_claims.main,['claim',originals[i],'--source-id',rule['source_id'],
            '--seed-file',str(root/('seed-'+str(i))),'--issued-at','2026-11-17T00:01:00Z',
            '--expires-at','2026-11-17T00:31:00Z','--output',claims[i],*common])
    bundle = root/'source-bundle.json'
    summary = run(source_claims.main,['bundle',*originals,'--claims',*claims,
        '--output',str(bundle),*common])
    context = [*common,'--bundle',str(bundle),'--expected-bundle-sha256',summary['bundle_sha256']]
    inputs = ([Path(p).read_bytes() for p in originals],(root/'source-requirements.json').read_bytes(),
              (root/'authority.json').read_bytes(),bundle.read_bytes())
    settings = dict(expected_requirements_sha256=owners._sha(inputs[1]),
        expected_authority_sha256=owners._sha(inputs[2]),expected_bundle_sha256=owners._sha(inputs[3]),
        scope='synthetic',namespace='synthetic-assets',at='2026-11-17T00:02:00Z')
    preview = owners.inspect(inputs,settings)
    group = next(g for g in preview['groups'] if g['state']=='pending_owner_acceptance')
    SigningKey,_,_ = auth._crypto(); key=SigningKey.generate()
    seed=root/'owner.seed';seed.touch(mode=0o600);seed.write_bytes(key.encode())
    policy = dict(schema_version=1,scope='synthetic',namespace='synthetic-assets',audience='host-triage',
        source_review_sha256=preview['source_review_sha256'],maximum_validity_seconds=3600,
        grants=[dict(group_id=group['group_id'],group_sha256=group['group_sha256'],
            owner_id='platform-team',key_id='platform-reviewer',
            public_key_b64=base64.b64encode(key.verify_key.encode()).decode('ascii'),status='active',
            not_before='2026-11-17T00:00:00Z',not_after='2026-11-18T00:00:00Z')])
    policy_data=_canonical(policy);(root/'owners.json').write_bytes(policy_data)
    return inputs,settings,policy_data,key,group,originals,context


def exercise():
    with tempfile.TemporaryDirectory(prefix='lab-host-responsibility-') as directory:
        root=Path(directory)
        inputs,settings,policy,key,group,originals,context=prepare_fixture(root)
        trust=['--policy',str(root/'owners.json'),'--expected-policy-sha256',owners._sha(policy),
               '--audience','host-triage']
        run(owners.main,['inspect',*originals,*context,'--output',str(root/'candidates.json')])
        claim=root/'owner-claim.json'
        run(owners.main,['claim',*originals,*context,*trust,'--group-id',group['group_id'],
            '--seed-file',str(root/'owner.seed'),'--issued-at','2026-11-17T00:01:00Z',
            '--expires-at','2026-11-17T00:31:00Z','--output',str(claim)])
        from source_review import _parse
        bundle=_canonical(dict(schema_version=1,claims=[_parse(claim.read_bytes())]))
        (root/'acceptances.json').write_bytes(bundle)
        accepted=['--claims',str(root/'acceptances.json'),'--expected-claims-sha256',owners._sha(bundle)]
        report=root/'roster.json'
        created=run(owners.main,['review',*originals,*context,*trust,*accepted,'--output',str(report)])
        received=run(owners.main,['verify',*originals,*context,*trust,*accepted,'--output',str(report),
            '--expected-report-sha256',created['output_sha256']])
        roster=_parse(report.read_bytes())
        if received['accepted_group_count']!=1 or len(roster['groups'])!=6:
            raise ValueError('host responsibility exercise did not reproduce')
        return dict(status='host_responsibility_exercise_passed',group_count=6,accepted_group_count=1,
            pending_or_blocked_group_count=5,received_report_reproduced=True,temporary_keys_only=True,
            unresolved_group_count=sum(g['state']=='blocked_identity_conflict' for g in roster['groups']),
            asset_ownership_verified=False,remediation_performed=False)


if __name__=='__main__':
    import json
    print(json.dumps(exercise(),sort_keys=True))
