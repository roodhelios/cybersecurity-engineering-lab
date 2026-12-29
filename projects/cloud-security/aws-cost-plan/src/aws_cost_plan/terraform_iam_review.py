"""Retain and reproduce an offline IAM review from exact saved Terraform plan bytes."""

import argparse
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from . import terraform_iam
from .cloudtrail_archive import _publish

MAX_PLAN_BYTES = 8 * 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
MODEL_FILES = ('iam_policy.py','terraform_iam.py','terraform_iam_review.py')


def _sha(raw): return hashlib.sha256(raw).hexdigest()


def _match(raw, expected, limit):
    if (type(raw) is not bytes or len(raw) > limit or type(expected) is not str or
            re.fullmatch('[0-9a-f]{64}', expected) is None or _sha(raw) != expected):
        raise ValueError('bounded bytes must match independent lowercase SHA-256')


def _read(path, limit):
    if os.name != 'posix': raise ValueError('private review requires POSIX')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),'rb') as source:
        info=os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('bounded regular file required')
        raw=source.read(limit+1)
    if len(raw) > limit: raise ValueError('file exceeds bound')
    return raw


def _render(value):
    chunks=[]; total=0
    encoder=json.JSONEncoder(sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':'))
    for chunk in encoder.iterencode(value):
        raw=chunk.encode('ascii');total+=len(raw)
        if total > MAX_REPORT_BYTES: raise ValueError('retained review exceeds report bound')
        chunks.append(raw)
    return b''.join(chunks)


def _model():
    # Fixed trusted-checkout paths only. No received code is loaded or executed.
    return _sha(_render({name:_sha(_read(Path(__file__).parent/name,MAX_PLAN_BYTES)) for name in MODEL_FILES}))


def build_review(data, *, expected_input_sha256, scope, require_policy=False):
    _match(data,expected_input_sha256,MAX_PLAN_BYTES)
    if scope not in ('synthetic','owned','authorized') or type(require_policy) is not bool:
        raise ValueError('explicit scope and boolean policy requirement required')
    assessed=terraform_iam.assess_terraform_plan(terraform_iam.load_terraform_json(data))
    if require_policy and not assessed.policies_reviewed:
        raise ValueError('no supported IAM policy documents')
    return dict(schema_version=1,report_type='retained-terraform-iam-review',scope=scope,
        input_sha256=expected_input_sha256,input_bytes=len(data),require_policy=require_policy,
        model_sha256=_model(),
        coverage=dict(planned_resources=assessed.planned_resources,policies_reviewed=assessed.policies_reviewed,
                      resources_outside_scope=assessed.planned_resources-assessed.policies_reviewed),
        findings=[finding.to_dict() for finding in assessed.findings],
        source_authenticated=False,aws_account_accessed=False,effective_permissions_verified=False)


def verify_review(data, report_data, *, expected_report_sha256, **settings):
    _match(report_data,expected_report_sha256,MAX_REPORT_BYTES)
    expected=build_review(data,**settings)
    retained=terraform_iam.load_terraform_json(report_data)
    if _render(retained) != _render(expected):raise ValueError('complete Terraform IAM review did not reproduce')
    return expected


def _summary(report, report_pin, status):
    return dict(status=status,input_sha256=report['input_sha256'],report_sha256=report_pin,
        **report['coverage'],finding_count=len(report['findings']),source_authenticated=False,
        aws_account_accessed=False,effective_permissions_verified=False)


def exercise():
    data=(Path(__file__).resolve().parents[2]/'examples/terraform-plan-iam.json').read_bytes()
    with tempfile.TemporaryDirectory(prefix='terraform-iam-review-') as directory:
        root=Path(directory);source=root/'plan.json';source.write_bytes(data);output=root/'review.json'
        common=[str(source),'--expected-input-sha256',_sha(data),'--scope','synthetic','--require-policy']
        with redirect_stdout(StringIO()) as captured,redirect_stderr(StringIO()):
            code=main(['create',*common,'--output',str(output)])
        created=json.loads(captured.getvalue())
        if code != (1 if created['finding_count'] else 0):raise ValueError('fixture create failed')
        raw=output.read_bytes()
        with redirect_stdout(StringIO()) as captured,redirect_stderr(StringIO()):
            verified=main(['verify',*common,str(output),'--expected-report-sha256',_sha(raw)])
        if verified != code or json.loads(captured.getvalue())['status'] != 'terraform_iam_review_reproduced':
            raise ValueError('fixture retained replay failed')
        edited=json.loads(raw);edited['findings']=[];edited['coverage']['policies_reviewed']=0
        changed=_render(edited)
        try:
            verify_review(data,changed,expected_report_sha256=_sha(changed),expected_input_sha256=_sha(data),
                          scope='synthetic',require_policy=True)
        except ValueError:pass
        else:raise ValueError('repinned edited review accepted')
    return dict(status='terraform_iam_review_exercise_passed',policies_reviewed=created['policies_reviewed'],
        finding_count=created['finding_count'],received_report_reproduced=True,repinned_edited_report='rejected',
        source_authenticated=False,aws_account_accessed=False,effective_permissions_verified=False,
        artifacts_retained=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands=parser.add_subparsers(dest='command',required=True);commands.add_parser('demo',allow_abbrev=False)
    for name in ('create','verify'):
        sub=commands.add_parser(name,allow_abbrev=False)
        sub.add_argument('input',type=Path);sub.add_argument('--expected-input-sha256',required=True)
        sub.add_argument('--scope',choices=('synthetic','owned','authorized'),required=True)
        sub.add_argument('--require-policy',action='store_true')
        if name == 'create':sub.add_argument('--output',type=Path,required=True)
        else:
            sub.add_argument('report',type=Path);sub.add_argument('--expected-report-sha256',required=True)
    args=parser.parse_args(argv)
    try:
        if args.command == 'demo':result=exercise()
        else:
            settings=dict(expected_input_sha256=args.expected_input_sha256,scope=args.scope,
                          require_policy=args.require_policy)
            if args.command == 'verify':
                raw=_read(args.report,MAX_REPORT_BYTES);_match(raw,args.expected_report_sha256,MAX_REPORT_BYTES)
                report=verify_review(_read(args.input,MAX_PLAN_BYTES),raw,
                    expected_report_sha256=args.expected_report_sha256,**settings)
                status='terraform_iam_review_reproduced'
            else:
                report=build_review(_read(args.input,MAX_PLAN_BYTES),**settings)
                raw=_render(report)+b'\n'
                if len(raw)>MAX_REPORT_BYTES:raise ValueError('report exceeds bound')
                _publish(args.output,raw);status='terraform_iam_review_created'
            result=_summary(report,_sha(raw),status)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError):
        print('error: Terraform IAM review unavailable; check private input, pins, scope, coverage and output',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 1 if args.command != 'demo' and report['findings'] else 0


if __name__ == '__main__':raise SystemExit(main())
