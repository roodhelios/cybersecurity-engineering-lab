"""Exercise aligned synthetic source claims without network or retained files."""

import json
import hashlib
import csv
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile

from dns_sources_review import review_sources
from dns_sources_verify import main as verify_cli, verify_sources


def table_exercise(examples, rendered, pins):
    """Exercise the private file interface and complete-report requirement."""
    with tempfile.TemporaryDirectory(prefix="dns-source-table-") as temporary:
        root = Path(temporary)
        report = root / "report.json"
        table = root / "review.csv"
        report.write_bytes(rendered)
        arguments = [str(report), str(examples / "after.json"), str(examples / "alternate-view.json"),
            str(examples / "after.json"), "--scope", str(examples / "scope.json"),
            "--expected-report-sha256", pins["expected_report_sha256"],
            "--expected-scope-sha256", pins["expected_scope_sha256"], "--table-output", str(table)]
        for pin in pins["expected_input_sha256"]:
            arguments.extend(["--expected-input-sha256", pin])
        with redirect_stdout(StringIO()) as output:
            if verify_cli(arguments) != 0:
                raise ValueError("recipient table export failed")
        summary = json.loads(output.getvalue())
        data = table.read_bytes()
        rows = list(csv.DictReader(StringIO(data.decode())))
        counts = {status: sum(row["status"] == status for row in rows)
                  for status in ("agreement", "disagreement", "single_observation", "not_observed")}
        if (len(rows) != 4 or [row["report_row"] for row in rows] != ["1", "2", "3", "4"] or
                any(count != 1 for count in counts.values()) or
                summary["table_sha256"] != hashlib.sha256(data).hexdigest()):
            raise ValueError("recipient rows did not preserve the complete review")
        filtered = json.loads(rendered)
        filtered["records"] = filtered["records"][:-1]
        report.write_text(json.dumps(filtered, sort_keys=True))
        arguments[arguments.index("--expected-report-sha256") + 1] = hashlib.sha256(report.read_bytes()).hexdigest()
        rejected_table = root / "filtered.csv"
        arguments[arguments.index("--table-output") + 1] = str(rejected_table)
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            code = verify_cli(arguments)
        if code != 2 or rejected_table.exists() or table.read_bytes() != data:
            raise ValueError("repinned incomplete report was not rejected before output")
        return {"recipient_table_rows": len(rows), "recipient_table_status_counts": counts,
                "repinned_filtered_report": "rejected", "existing_table_preserved": True}


def main():
    examples = Path(__file__).with_name("examples")
    first = (examples / "after.json").read_bytes()
    second = (examples / "alternate-view.json").read_bytes()
    scope = (examples / "scope.json").read_bytes()
    result = review_sources([first, second, first], scope)
    expected = {"agreement": 1, "disagreement": 1, "single_observation": 1, "not_observed": 1}
    if result["status_counts"] != expected or result["identical_input_groups"] != [[1, 3]]:
        raise ValueError("synthetic source grouping did not reproduce")
    rendered = json.dumps(result, sort_keys=True).encode()
    pins = dict(expected_report_sha256=hashlib.sha256(rendered).hexdigest(),
                expected_input_sha256=[hashlib.sha256(data).hexdigest() for data in (first, second, first)],
                expected_scope_sha256=hashlib.sha256(scope).hexdigest())
    reproduced = verify_sources(rendered, [first, second, first], scope, **pins)
    try:
        verify_sources(rendered, [first + b"\n", second, first], scope, **pins)
    except ValueError:
        pass
    else:
        raise ValueError("changed original bytes were accepted")
    table_summary = table_exercise(examples, rendered, pins)
    print(json.dumps({"status": "dns_source_review_exercise_passed",
        "status_counts": result["status_counts"], "supplied_input_count": 3,
        "distinct_input_byte_count": 2, "identical_input_groups": [[1, 3]],
        "recipient_status": reproduced["status"], "changed_original": "rejected", **table_summary,
        "interpretation": "Synthetic claims only. Agreement is not independent corroboration or truth; "
            "disagreement and missing observations are not security findings."}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
