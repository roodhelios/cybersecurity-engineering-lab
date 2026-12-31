"""Discover bundled exercises or review explicitly selected saved local telemetry."""

import argparse
import json
import shlex
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DNS = 'projects/asset-intelligence/dns-review/'
AUTH = DNS+'requirements-auth.txt'

# Catalog commands are repository constants. Exercise names never become paths or commands.
EXERCISES = (
    ('asset-source-table', ('projects/asset-intelligence/asset-identity-review/source_review_csv.py', 'demo'),
     'standard-library', 'Export and reproduce every host group under independently pinned source constraints'),
    ("tcp-reset-text-handoff", ("projects/network-defense/tcp-reset-review/zeek_case_handoff.py", "demo"),
     "standard-library", "Carry and reproduce an original Zeek text case after removing its separate inputs"),
    ('tcp-reset-text-case', ('projects/network-defense/tcp-reset-review/zeek_text_case.py', 'demo'),
     'standard-library', 'Reproduce application and capture claims from an original plain/gzip Zeek text log'),
    ('tcp-reset-case', ('projects/network-defense/tcp-reset-review/evidence_case.py', 'demo'),
     'standard-library', 'Reproduce application and capture claims against one saved connection export'),
    ('tcp-reset-quality', ('projects/network-defense/tcp-reset-review/capture_quality.py', 'demo'),
     'standard-library', 'Review saved capture-loss intervals without suppressing reset findings'),
    ('tcp-reset-context', ('projects/network-defense/tcp-reset-review/application_context.py', 'demo'),
     'standard-library', 'Join saved application claims while preserving all recorded TCP reset findings'),
    ('terraform-iam-coverage', ('projects/cloud-security/aws-cost-plan/demo_terraform_iam_coverage.py',),
     'standard-library', 'Distinguish unsupported resources, reviewed policies and flagged permissions'),
    ('cloudtrail-archive', ('projects/cloud-security/aws-cost-plan/demo_cloudtrail_archive.py',),
     'standard-library', 'Restore and reproduce a synthetic CloudTrail case and exact originals'),
    ('arp-compare', ('projects/network-defense/arp-consistency/demo_comparison.py',),
     'standard-library', 'Compare and reproduce saved synthetic ARP observation changes'),
    ('malware-note-coverage', ('-m', 'projects.malware_analysis.demo_note_coverage'),
     'standard-library', 'Contrast supplied-note requirements with pinned evidence-reference replay'),
    ('malware-notes', ('-m', 'projects.malware_analysis.report_summary',
                       'projects/malware_analysis/examples/synthetic-behavior-report-v2.json'),
     'standard-library', 'Summarize inert analysis notes without opening a sample'),
    ('zeek-review', ('projects/detection-engineering/event-normalizer/demo_zeek_review.py',),
     'standard-library', 'Reproduce original gzip Zeek text findings and source-line references'),
    ('mixed-jsonl-review', ('projects/detection-engineering/event-normalizer/demo_mixed_jsonl_review.py',),
     'standard-library', 'Replay a pinned mixed gzip input and trace Zeek findings to original lines'),
    ('dns-sources', (DNS+'demo_dns_sources.py',), 'standard-library',
     'Group aligned saved DNS address claims while retaining conflicts and missing observations'),
    ('asset-identity', ('projects/asset-intelligence/asset-identity-review/asset_review.py', 'demo'),
     'standard-library', 'Group scoped mock host identifiers without hiding contradictory claims'),
    ('osquery-hosts', ('projects/asset-intelligence/asset-identity-review/demo_osquery_review.py',),
     'standard-library', 'Review a pinned saved osquery host export with explicit peer claims'),
    ('gzip-events', ('projects/detection-engineering/event-normalizer/demo_gzip_jsonl.py',),
     'standard-library', 'Normalize, correlate and reproduce saved gzip JSON Lines with failed-output preservation'),
    ('asset-source-auth', ('projects/asset-intelligence/asset-identity-review/source_auth.py', 'demo'),
     AUTH, 'Authenticate each expected source key and reproduce its received identity review'),
    ('host-responsibility', ('projects/asset-intelligence/asset-identity-review/demo_host_responsibility.py',),
     AUTH, 'Verify one enrolled owner-key acceptance while retaining every pending or blocked host group'),
    ('host-assignment', ('projects/asset-intelligence/asset-identity-review/demo_host_assignment.py',),
     AUTH, 'Retain an exact host review assignment and an operator-selected successor in native SQLite'),
    ('host-transfer', ('projects/asset-intelligence/asset-identity-review/host_transfer.py',),
     AUTH, 'Require old-owner consent and successor acceptance for one exact local review transfer'),
    ('host-history-checkpoint', ('projects/asset-intelligence/asset-identity-review/demo_host_history_checkpoint.py',),
     AUTH, 'Compare complete consent-required host history against an independently retained checkpoint'),
    ('dns-recipient', (DNS+'demo_authorized_handoff.py',), AUTH,
     'Check recipient-signed requirements using temporary keys'),
    ('dns-reviewers', (DNS+'demo_reviewer_handoff.py',), AUTH,
     'Check finding-scoped risk and team review signatures'),
    ('dns-responsibility', (DNS+'demo_responsibility.py',), AUTH,
     'Accept one exact review task with an enrolled key'),
    ('dns-journal', (DNS+'demo_assignment_journal.py',), AUTH,
     'Serialize verified review acceptances in temporary SQLite'),
    ('dns-release', (DNS+'demo_assignment_lifecycle.py',), AUTH,
     'Release a task and verify a fresh successor'),
    ('dns-checkpoint', (DNS+'demo_journal_checkpoint.py',), AUTH,
     'Detect version-1 journal rollback relative to a retained checkpoint'),
    ('dns-lifecycle-checkpoint', (DNS+'demo_lifecycle_checkpoint.py',), AUTH,
     'Check version-2 acceptance and release state together'),
    ('dns-enrollment', (DNS+'demo_journal_enrollment.py',), AUTH,
     'Check version-3 journal identity and enrolled history'),
)


def _entrypoint(command):
    return Path(command[1].replace('.', '/')+'.py') if command[0] == '-m' else Path(command[0])


def _area(command):
    return _entrypoint(command).parts[1].replace('_', '-')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    listing = commands.add_parser('list', help='list exercises without importing or running them', allow_abbrev=False)
    listing.add_argument('--format', choices=('text', 'json'), default='text')
    listing.add_argument('--area', choices=sorted({_area(item[1]) for item in EXERCISES}),
                         help='select one project area without running its exercises')
    listing.add_argument('--dependencies', choices=('all', 'standard-library', 'optional'), default='all',
                         help='filter declared requirements; does not inspect installed packages')
    run = commands.add_parser('run', help='run one bundled synthetic exercise; no external input paths', allow_abbrev=False)
    run.add_argument('exercise', choices=[item[0] for item in EXERCISES])
    explain = commands.add_parser('explain', help='inspect the command, dependencies and project guide without running it', allow_abbrev=False)
    explain.add_argument('exercise', choices=[item[0] for item in EXERCISES])
    explain.add_argument('--format', choices=('text', 'json'), default='text')
    telemetry = commands.add_parser('telemetry', help='create, reproduce or trace a private review of saved local telemetry', allow_abbrev=False)
    telemetry_commands = telemetry.add_subparsers(dest='telemetry_command', required=True)
    for operation in ('create', 'verify', 'trace', 'references'):
        selected = telemetry_commands.add_parser(operation, allow_abbrev=False)
        selected.add_argument('input', type=Path)
        selected.add_argument('--input-format', choices=('jsonl', 'zeek-text'), required=True)
        selected.add_argument('--scope', choices=('synthetic', 'owned', 'authorized'), required=True)
        selected.add_argument('--expected-input-sha256', required=True)
        if operation == 'create': selected.add_argument('--output', type=Path, required=True)
        else:
            selected.add_argument('report', type=Path)
            selected.add_argument('--expected-report-sha256', required=True)
        if operation == 'trace': selected.add_argument('--line', type=int, required=True)
        if operation in ('trace', 'references'): selected.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == 'telemetry':
        # Also support running this file directly from outside the checkout.
        sys.path.insert(0, str(ROOT))
        try:
            from lab.telemetry import run as review_telemetry
            return review_telemetry(args)
        finally:
            sys.path.remove(str(ROOT))
    if args.command == 'list':
        rows = [dict(name=name, dependencies=dependencies, description=description)
                for name, command, dependencies, description in EXERCISES
                if (args.area is None or _area(command) == args.area) and
                   (args.dependencies == 'all' or
                    (dependencies == 'standard-library') == (args.dependencies == 'standard-library'))]
        if args.format == 'json':
            print(json.dumps(dict(schema_version=1, exercises=rows), sort_keys=True))
        else:
            print('Bundled synthetic exercises. Python 3.11+ on POSIX. No network calls.')
            if not rows: print('No bundled exercises match the selected filters.')
            for row in rows:
                print(f"{row['name']}: {row['description']} [{row['dependencies']}]")
            print('Run: python -m lab run NAME. Detailed commands and limits: docs/local-workflows.md')
        return 0
    name, command, dependencies, description = next(item for item in EXERCISES if item[0] == args.exercise)
    if args.command == 'explain':
        entrypoint = _entrypoint(command)
        guide = next(parent/'README.md' for parent in (ROOT/entrypoint).parents
                     if parent.is_relative_to(ROOT) and (parent/'README.md').is_file())
        row = dict(schema_version=1, name=name, description=description, dependencies=dependencies,
            command=['python', *command], entrypoint=entrypoint.as_posix(),
            guide=guide.relative_to(ROOT).as_posix(), run_command=['python', '-m', 'lab', 'run', name],
            executed=False, dependencies_checked=False)
        if args.format == 'json':
            print(json.dumps(row, sort_keys=True))
        else:
            print(f"{name}: {description}")
            print('Dependencies: '+dependencies+' (not checked or installed)')
            print('Entry point: '+row['entrypoint'])
            print('Guide: '+row['guide'])
            print('Underlying command from checkout root: '+shlex.join(row['command']))
            print('Run bundled exercise: '+shlex.join(row['run_command']))
            print('Inspection only. No exercise imported or executed.')
        return 0
    try:
        return subprocess.run([sys.executable, *command], cwd=ROOT, check=False).returncode
    except OSError:
        print('error: exercise could not start; check the Python environment and checkout', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
