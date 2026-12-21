"""Carry one original-text TCP evidence case and its exact inputs in one private file."""

import argparse
import csv
import gzip
from io import BytesIO
from itertools import islice
import json
import os
from pathlib import Path
from struct import Struct
import sys
import tempfile

import application_context as application
import capture_quality as quality
import evidence_case_table as case_table
import tcp_reset_review as reset
import zeek_text_case as case


MAGIC = b"ZEEKCASE\x01"
LENGTHS = Struct(">4I")
ROLES = ("source", "context", "loss", "report")
LIMITS = (reset.MAX_BYTES, application.MAX_CONTEXT_BYTES, quality.MAX_LOSS_BYTES, case.MAX_REPORT_BYTES)
HEADER_BYTES = len(MAGIC) + LENGTHS.size
MAX_BYTES = HEADER_BYTES + sum(LIMITS)


def _members(data):
    if len(data) < HEADER_BYTES or not data.startswith(MAGIC):
        raise ValueError("unsupported case handoff header")
    lengths = LENGTHS.unpack_from(data, len(MAGIC))
    if any(size > limit or (size == 0 and role != "loss")
           for role, size, limit in zip(ROLES, lengths, LIMITS, strict=True)):
        raise ValueError("member outside its size bound")
    if len(data) != HEADER_BYTES + sum(lengths):
        raise ValueError("handoff length differs from header")
    members = []
    offset = HEADER_BYTES
    for size in lengths:
        members.append(data[offset:offset + size])
        offset += size
    return members


def _summary(data, checked, status):
    return dict(status=status, handoff_sha256=quality._digest(data), member_count=len(ROLES),
        finding_count=checked["finding_count"],
        original_evidence_references=checked["original_evidence_references"],
        missing_application_connections=checked["missing_application_connections"],
        compression=checked["compression"], source_authenticity_verified=False,
        reset_cause_verified=False)


def build_handoff(source, context, loss, report, **settings):
    """Pack only after the original report reproduces using sender-supplied pins."""
    checked = case.verify_text_case(source, context, loss, report, **settings)
    members = (source, context, loss, report)
    data = b"".join((MAGIC, LENGTHS.pack(*map(len, members)), *members))
    return data, _summary(data, checked, "zeek_case_handoff_created")


def _pinned_members(data, expected_handoff_sha256):
    quality._pin(data, expected_handoff_sha256, MAX_BYTES)
    members = _members(data)
    pins = {f"expected_{role}_sha256": quality._digest(member)
            for role, member in zip(ROLES, members, strict=True)}
    return members, pins


def verify_handoff(data, *, expected_handoff_sha256, **settings):
    """Check the independently pinned file, then replay with recipient settings."""
    members, pins = _pinned_members(data, expected_handoff_sha256)
    # The envelope pin binds every byte. Replay detects inconsistent members even
    # when the sender supplied a matching envelope digest.
    checked = case.verify_text_case(*members, **pins, **settings)
    return _summary(data, checked, "zeek_case_handoff_reproduced")


def render_handoff_table(data, *, expected_handoff_sha256, **settings):
    """Render the native minimized CSV after complete replay from the pinned handoff."""
    members, pins = _pinned_members(data, expected_handoff_sha256)
    table, checked = case_table.render_table(*members, source_format="zeek-text", **pins, **settings)
    summary = _summary(data, checked, "zeek_case_handoff_table_created")
    return table, dict(summary, table_sha256=quality._digest(table),
                       row_count=checked["original_evidence_references"])


def trace_handoff_line(data, *, expected_handoff_sha256, original_line, **settings):
    """Return one selected finding row without restoring the original log."""
    if type(original_line) is not int or original_line < 1:
        raise ValueError("a positive original Zeek line number is required")
    members, pins = _pinned_members(data, expected_handoff_sha256)
    checked = case.verify_text_case(*members, **pins, **settings)
    rows = json.loads(members[3])["original_finding_connections"]
    digests = {row["original_line_sha256"] for row in rows if row["original_line"] == original_line}
    if len(digests) != 1:
        raise ValueError("line is not identified by the reproduced findings")
    data_source = members[0]
    if checked["compression"] == "gzip":
        with gzip.GzipFile(fileobj=BytesIO(data_source)) as source:
            data_source = source.read(reset.MAX_BYTES + 1)
    if len(data_source) > reset.MAX_BYTES:
        raise ValueError("expanded source exceeds bound")
    raw = next(islice(BytesIO(data_source), original_line - 1, original_line))
    raw = raw.removesuffix(b"\n").removesuffix(b"\r")
    digest, = digests
    quality._pin(raw, digest, reset.MAX_LINE_BYTES)
    return raw, dict(status="zeek_case_handoff_line_traced", original_zeek_line=original_line,
                     original_line_sha256=digest, handoff_sha256=expected_handoff_sha256,
                     source_authenticity_verified=False, reset_cause_verified=False)


def _publish(path, data):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".zeek-case-", delete=False) as output:
            temporary = Path(output.name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def exercise():
    examples = Path(__file__).parent / "examples"
    settings = dict(scope="synthetic", peer="fixture-worker", min_resets=3,
                    window_seconds=60, context_skew_seconds=2)
    with tempfile.TemporaryDirectory(prefix="zeek-case-handoff-") as directory:
        folder = Path(directory)
        source = folder / "connections.log.gz"
        source.write_bytes(gzip.compress((examples / "connections.log").read_bytes(), mtime=0))
        context = folder / "context.json"
        context.write_bytes((examples / "application-context.json").read_bytes())
        loss = folder / "loss.jsonl"
        loss.write_bytes((examples / "capture-loss.jsonl").read_bytes())
        originals = [path.read_bytes() for path in (source, context, loss)]
        pins = {f"expected_{role}_sha256": quality._digest(raw)
                for role, raw in zip(ROLES[:3], originals, strict=True)}
        report = quality._canonical(case.review_text_case(*originals, **pins, **settings)) + b"\n"
        report_path = folder / "report.json"
        report_path.write_bytes(report)
        data, created = build_handoff(*originals, report,
            expected_report_sha256=quality._digest(report), **pins, **settings)
        handoff = folder / "review.tcp-case"
        _publish(handoff, data)
        for path in (source, context, loss, report_path):
            path.unlink()
        table, checked = render_handoff_table(quality._read(handoff, MAX_BYTES),
            expected_handoff_sha256=created["handoff_sha256"], **settings)
        table_path = folder / "review.csv"
        _publish(table_path, table)
        with table_path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        raw, traced = trace_handoff_line(quality._read(handoff, MAX_BYTES),
            expected_handoff_sha256=created["handoff_sha256"], original_line=11, **settings)
        selected = folder / "selected-line.tsv"
        _publish(selected, raw)
        if quality._digest(selected.read_bytes()) != traced["original_line_sha256"]:
            raise ValueError("traced line did not reproduce")
        if [row["original_zeek_line"] for row in rows] != ["9", "11", "13"]:
            raise ValueError("handoff table did not preserve the original lines")
    if (checked["finding_count"], checked["original_evidence_references"],
            checked["missing_application_connections"], checked["compression"]) != (1, 3, 1, "gzip"):
        raise ValueError("handoff exercise did not reproduce expected findings")
    return dict(checked, status="zeek_case_handoff_exercise_passed", separate_inputs_removed=True, traced_original_zeek_line=11)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", allow_abbrev=False)
    for command in ("create", "verify", "table", "trace"):
        selected = commands.add_parser(command, allow_abbrev=False)
        selected.add_argument("--scope", choices=("synthetic", "owned", "authorized"), required=True)
        selected.add_argument("--peer", required=True)
        for name in ("min-resets", "window-seconds", "context-skew-seconds"):
            selected.add_argument("--" + name, type=int, required=True)
        if command == "create":
            for role in ROLES:
                selected.add_argument(role, type=Path)
                selected.add_argument(f"--expected-{role}-sha256", required=True)
            selected.add_argument("--output", type=Path, required=True)
        else:
            selected.add_argument("handoff", type=Path)
            selected.add_argument("--expected-handoff-sha256", required=True)
            if command in ("table", "trace"):
                selected.add_argument("--output", type=Path, required=True)
            if command == "trace":
                selected.add_argument("--original-line", type=int, required=True)
    args = vars(parser.parse_args(argv))
    command = args.pop("command")
    try:
        if command == "demo":
            result = exercise()
        elif command == "create":
            originals = [quality._read(args.pop(role), limit) for role, limit in zip(ROLES, LIMITS, strict=True)]
            output = args.pop("output")
            raw, result = build_handoff(*originals, **args)
            _publish(output, raw)
        else:
            data = quality._read(args.pop("handoff"), MAX_BYTES)
            if command in ("table", "trace"):
                destination = args.pop("output")
                render = render_handoff_table if command == "table" else trace_handoff_line
                output, result = render(data, **args)
                _publish(destination, output)
            else:
                result = verify_handoff(data, **args)
    except (OSError, EOFError, ValueError, TypeError, KeyError, UnicodeError, RecursionError,
            OverflowError, StopIteration):
        print("error: Zeek case handoff failed; check local bytes, pins, settings and output path", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
