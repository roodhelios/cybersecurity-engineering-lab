"""Exercise an offline handoff against the native original-text case model."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import csv
import gzip
import json
from pathlib import Path
import tempfile
import unittest

import zeek_case_handoff as handoff
import zeek_text_case as case


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SETTINGS = dict(scope="synthetic", peer="fixture-worker", min_resets=3,
                window_seconds=60, context_skew_seconds=2)


class CaseHandoffTests(unittest.TestCase):
    def fixture(self, *, compressed=False, missing_loss=False):
        source, context, loss = [(EXAMPLES / filename).read_bytes() for filename in
                                  ("connections.log", "application-context.json", "capture-loss.jsonl")]
        if compressed:
            source = gzip.compress(source, mtime=0)
        if missing_loss:
            loss = b""
        originals = (source, context, loss)
        pins = {f"expected_{role}_sha256": case.quality._digest(raw)
                for role, raw in zip(handoff.ROLES[:3], originals, strict=True)}
        report = case.quality._canonical(case.review_text_case(*originals, **pins, **SETTINGS)) + b"\n"
        return (*originals, report), dict(pins, expected_report_sha256=case.quality._digest(report))

    def verify(self, data, **settings):
        return handoff.verify_handoff(data, expected_handoff_sha256=case.quality._digest(data),
                                      **(SETTINGS | settings))

    def test_exact_members_and_complete_replay_for_plain_and_gzip(self):
        for compressed, missing_loss in ((False, False), (True, True)):
            with self.subTest(compressed=compressed, missing_loss=missing_loss):
                members, pins = self.fixture(compressed=compressed, missing_loss=missing_loss)
                data, created = handoff.build_handoff(*members, **pins, **SETTINGS)
                self.assertEqual(handoff.build_handoff(*members, **pins, **SETTINGS)[0], data)
                self.assertEqual(tuple(handoff._members(data)), members)
                checked = self.verify(data)
                self.assertEqual(checked["handoff_sha256"], created["handoff_sha256"])
                self.assertEqual(checked["compression"], "gzip" if compressed else "none")
                self.assertEqual(checked["original_evidence_references"], 3)
                self.assertEqual(checked["missing_application_connections"], 1)
                self.assertFalse(checked["source_authenticity_verified"])

    def test_repinning_inconsistent_report_and_selecting_wrong_settings_fail(self):
        members, pins = self.fixture()
        data, _ = handoff.build_handoff(*members, **pins, **SETTINGS)
        with self.assertRaises(ValueError):
            self.verify(data, min_resets=4)
        forged = json.loads(members[-1])
        forged["original_finding_connections"][0]["original_line"] += 1
        edited = case.quality._canonical(forged)
        with self.assertRaises(ValueError):
            handoff.build_handoff(*members[:3], edited,
                **(pins | {"expected_report_sha256": case.quality._digest(edited)}), **SETTINGS)
        replacements = (*members[:3], edited)
        envelope = b"".join((handoff.MAGIC, handoff.LENGTHS.pack(*map(len, replacements)), *replacements))
        with self.assertRaises(ValueError):
            self.verify(envelope)
        with self.assertRaises(ValueError):
            handoff.render_handoff_table(envelope, expected_handoff_sha256=case.quality._digest(envelope),
                                         **SETTINGS)

    def test_rejects_length_mismatch_missing_header_and_pin_before_replay(self):
        members, pins = self.fixture()
        data, _ = handoff.build_handoff(*members, **pins, **SETTINGS)
        oversized = handoff.MAGIC + handoff.LENGTHS.pack(handoff.LIMITS[0] + 1, 1, 1, 1)
        for malformed in (b"unknown" + data, data[:-1], data + b"\0", oversized):
            with self.subTest(size=len(malformed)), self.assertRaises(ValueError):
                self.verify(malformed)
        with self.assertRaisesRegex(ValueError, "independent pin"):
            handoff.verify_handoff(data, expected_handoff_sha256="0" * 64, **SETTINGS)

    def test_cli_private_create_verify_and_no_overwrite(self):
        members, pins = self.fixture(compressed=True)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / name for name in handoff.ROLES]
            for path, raw in zip(paths, members, strict=True):
                path.write_bytes(raw)
            output = root / "private.tcp-case"
            options = [word for key, value in SETTINGS.items()
                       for word in ("--" + key.replace("_", "-"), str(value))]
            create = ["create", *map(str, paths), *options, "--output", str(output),
                      *(word for key, value in pins.items() for word in ("--" + key.replace("_", "-"), value))]
            with redirect_stdout(StringIO()) as stdout:
                self.assertEqual(handoff.main(create), 0)
            summary = json.loads(stdout.getvalue())
            self.assertEqual(summary["status"], "zeek_case_handoff_created")
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            before = output.read_bytes()
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as errors:
                self.assertEqual(handoff.main(create), 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertNotIn(str(root), errors.getvalue())
            self.assertEqual(output.read_bytes(), before)
            for path in paths:
                path.unlink()
            with redirect_stdout(StringIO()) as stdout:
                self.assertEqual(handoff.main(["verify", str(output), *options,
                    "--expected-handoff-sha256", summary["handoff_sha256"]]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["status"], "zeek_case_handoff_reproduced")
            for private in (str(root), SETTINGS["peer"]):
                self.assertNotIn(private, stdout.getvalue())

    def test_table_cli_matches_native_csv_after_separate_originals_are_gone(self):
        members, pins = self.fixture(compressed=True)
        data, created = handoff.build_handoff(*members, **pins, **SETTINGS)
        expected, _ = handoff.case_table.render_table(*members, source_format="zeek-text", **pins, **SETTINGS)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            received = root / "received.tcp-case"
            output = root / "private.csv"
            received.write_bytes(data)
            options = [word for key, value in SETTINGS.items()
                       for word in ("--" + key.replace("_", "-"), str(value))]
            command = ["table", str(received), *options, "--output", str(output),
                       "--expected-handoff-sha256", created["handoff_sha256"]]
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(handoff.main(command), 0)
            summary = json.loads(out.getvalue())
            self.assertEqual(summary["status"], "zeek_case_handoff_table_created")
            self.assertEqual(summary["row_count"], 3)
            self.assertEqual(summary["table_sha256"], case.quality._digest(expected))
            self.assertEqual(output.read_bytes(), expected)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            rows = list(csv.DictReader(StringIO(expected.decode())))
            self.assertEqual([row["original_zeek_line"] for row in rows], ["9", "11", "13"])
            self.assertEqual([row["application_state"] for row in rows], ["supplied", "supplied", "missing"])
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(handoff.main(command), 2)
            self.assertEqual(output.read_bytes(), expected)
            output.unlink()
            command[-1] = "0" * 64
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as errors:
                self.assertEqual(handoff.main(command), 2)
            self.assertFalse(output.exists())
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn(directory, errors.getvalue())
            self.assertEqual(received.read_bytes(), data)

    def test_trace_returns_exact_finding_record_from_gzip_and_rejects_other_lines(self):
        members, pins = self.fixture(compressed=True)
        data, receipt = handoff.build_handoff(*members, **pins, **SETTINGS)
        options = dict(expected_handoff_sha256=receipt["handoff_sha256"], **SETTINGS)
        raw, summary = handoff.trace_handoff_line(data, original_line=11, **options)
        self.assertEqual(raw, gzip.decompress(members[0]).split(b"\n")[10].removesuffix(b"\r"))
        self.assertEqual(case.quality._digest(raw), summary["original_line_sha256"])
        for missing in (0, True, 10, 1000):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                handoff.trace_handoff_line(data, original_line=missing, **options)

    def test_trace_cli_publishes_only_one_private_line_and_preserves_existing_files(self):
        members, pins = self.fixture(compressed=False)
        data, receipt = handoff.build_handoff(*members, **pins, **SETTINGS)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, output = root / "saved.tcp-case", root / "line.tsv"
            path.write_bytes(data)
            options = [word for key, value in SETTINGS.items()
                       for word in ("--" + key.replace("_", "-"), str(value))]
            common = ["trace", str(path), *options, "--expected-handoff-sha256", receipt["handoff_sha256"],
                      "--output", str(output), "--original-line"]
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as err:
                self.assertEqual(handoff.main([*common, "10"]), 2)
            self.assertFalse(output.exists())
            self.assertEqual(stdout.getvalue(), "")
            self.assertNotIn(directory, err.getvalue())
            with redirect_stdout(StringIO()) as stdout:
                self.assertEqual(handoff.main([*common, "11"]), 0)
            raw = output.read_bytes()
            self.assertEqual(raw, members[0].split(b"\n")[10].removesuffix(b"\r"))
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(stdout.getvalue())["original_line_sha256"], case.quality._digest(raw))
            self.assertNotIn(raw.decode(), stdout.getvalue())
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(handoff.main([*common, "11"]), 2)
            self.assertEqual(output.read_bytes(), raw)
            self.assertEqual(path.read_bytes(), data)
