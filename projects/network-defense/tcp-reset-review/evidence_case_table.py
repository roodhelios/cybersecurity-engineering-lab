"""Export minimized table rows only after reproducing a complete TCP evidence case."""

import argparse
import csv
import io
import json
from pathlib import Path
import sys

import evidence_case as case
import zeek_text_case as text_case

MAX_TABLE_BYTES=4*1024*1024
SOURCE_FORMATS=('jsonl','zeek-text')
FIELDS=('finding_record','connection_line','application_state','context_record_index',
        'application_outcome_claim','capture_signal','measurement_line')


def render_table(source,context,loss,report,*,expected_report_sha256,source_format='jsonl',**settings):
    if source_format not in SOURCE_FORMATS:
        raise ValueError('explicit supported case source format required')
    original_text=source_format=='zeek-text'
    verify=text_case.verify_text_case if original_text else case.verify_case
    checked=verify(source,context,loss,report,expected_report_sha256=expected_report_sha256,**settings)
    # Complete strict replay above precedes parsing any received display fields.
    document=json.loads(report.decode('utf-8'))
    output=io.StringIO(newline='');writer=csv.writer(output,lineterminator='\n')
    writer.writerow(FIELDS + (('original_zeek_line',) if original_text else ()))
    for row in document['original_finding_connections' if original_text else 'finding_connections']:
        app=row['application_context']
        fields=(row['finding_record'],row['connection_line'],'missing' if app is None else 'supplied',
            '' if app is None else app['context_record_index'],
            '' if app is None else app['outcome_claim'],row['capture_signal'],
            '' if row['measurement_line'] is None else row['measurement_line'])
        writer.writerow(fields + ((row['original_line'],) if original_text else ()))
    data=output.getvalue().encode('utf-8')
    if len(data)>MAX_TABLE_BYTES:raise ValueError('case table exceeds bound')
    return data,checked


def table_review(source,context,loss,report,path,*,verify=False,expected_table_sha256=None,**settings):
    if type(verify) is not bool:raise ValueError('explicit table mode required')
    data,checked=render_table(source,context,loss,report,**settings)
    if verify:
        retained=case.quality._read(path,MAX_TABLE_BYTES)
        case.quality._pin(retained,expected_table_sha256,MAX_TABLE_BYTES)
        if retained!=data:raise ValueError('table does not match reproduced case')
    else:
        if expected_table_sha256 is not None:raise ValueError('table pin belongs to verification')
        case.reset._publish(Path(path),data.decode('utf-8'))
    return dict(status='tcp_reset_case_table_reproduced' if verify else 'tcp_reset_case_table_created',
        table_sha256=case.quality._digest(data),report_sha256=checked['report_sha256'],
        row_count=checked['finding_connection_count'],finding_count=checked['finding_count'],
        findings_suppressed=0,source_authenticity_verified=False,reset_cause_verified=False)


def exercise(source_format='jsonl'):
    import tempfile
    root=Path(__file__).parent/'examples'
    original_text=source_format=='zeek-text'
    inputs=[(root/name).read_bytes() for name in
            ('connections.log' if original_text else 'connections.jsonl','application-context.json','capture-loss.jsonl')]
    settings=dict(scope='synthetic',peer='fixture-worker',min_resets=3,window_seconds=60,context_skew_seconds=2)
    for name,data in zip(('source','context','loss'),inputs):settings['expected_'+name+'_sha256']=case.quality._digest(data)
    build=text_case.review_text_case if original_text else case.review_case
    report=case.quality._canonical(build(*inputs,**settings))
    settings['source_format']=source_format
    settings['expected_report_sha256']=case.quality._digest(report)
    with tempfile.TemporaryDirectory(prefix='tcp-case-table-') as temporary:
        path=Path(temporary)/'review.csv';created=table_review(*inputs,report,path,**settings)
        checked=table_review(*inputs,report,path,verify=True,expected_table_sha256=created['table_sha256'],**settings)
        rows=list(csv.DictReader(io.StringIO(path.read_text())))
        if [row['application_state'] for row in rows]!=['supplied','supplied','missing']:
            raise ValueError('table fixture did not preserve missing context')
        if original_text and [row['original_zeek_line'] for row in rows]!=['9','11','13']:
            raise ValueError('table fixture did not preserve original Zeek lines')
    if original_text:
        checked['original_zeek_lines']=[int(row['original_zeek_line']) for row in rows]
    return dict(checked,status='tcp_reset_case_table_exercise_passed',missing_application_rows=1)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    commands=parser.add_subparsers(dest='command',required=True)
    demo=commands.add_parser('demo',allow_abbrev=False)
    demo.add_argument('--source-format',choices=SOURCE_FORMATS,default='jsonl')
    for command in ('create','verify'):
        selected=commands.add_parser(command,allow_abbrev=False)
        selected.add_argument('--source-format',choices=SOURCE_FORMATS,default='jsonl')
        for field in ('source','context','loss','report'):
            selected.add_argument(field,type=Path);selected.add_argument('--expected-'+field+'-sha256',required=True)
        selected.add_argument('--scope',choices=('synthetic','owned','authorized'),required=True)
        selected.add_argument('--peer',required=True)
        for field in ('min-resets','window-seconds','context-skew-seconds'):
            selected.add_argument('--'+field,type=int,required=True)
        selected.add_argument('--table' if command=='verify' else '--output',dest='path',type=Path,required=True)
        if command=='verify':selected.add_argument('--expected-table-sha256',required=True)
    args=vars(parser.parse_args(argv));command=args.pop('command')
    try:
        if command=='demo':result=exercise(args['source_format'])
        else:
            inputs=[case.quality._read(args.pop(field),limit) for field,limit in
                (('source',case.reset.MAX_BYTES),('context',case.application.MAX_CONTEXT_BYTES),
                 ('loss',case.quality.MAX_LOSS_BYTES),('report',text_case.MAX_REPORT_BYTES
                  if args['source_format']=='zeek-text' else case.MAX_REPORT_BYTES))]
            result=table_review(*inputs,verify=command=='verify',**args)
    except (OSError,EOFError,ValueError,TypeError,KeyError,UnicodeError,RecursionError,OverflowError,StopIteration):
        print('error: TCP case table failed; check private originals, independent pins and selected settings',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True));return 0


if __name__=='__main__':raise SystemExit(main())
