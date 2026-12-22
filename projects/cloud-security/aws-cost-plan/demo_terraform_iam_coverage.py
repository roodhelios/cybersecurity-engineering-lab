"""Contrast three offline Terraform IAM review outcomes using synthetic plans."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "src"))

from aws_cost_plan.terraform_iam_cli import main as review


def run_demo():
    fixture = HERE / "examples" / "terraform-plan-iam.json"
    existing = json.loads(fixture.read_bytes())
    policy = existing["planned_values"]["root_module"]["resources"][0]
    role = dict(address="aws_iam_role.synthetic", type="aws_iam_role", mode="managed", values={})

    def write_plan(path, resources):
        plan = dict(format_version=existing["format_version"],
                    planned_values=dict(root_module=dict(resources=resources)))
        path.write_text(json.dumps(plan), encoding="utf-8")

    def check(path, *flags):
        output, error = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = review([str(path), *flags])
        return code, json.loads(output.getvalue()) if output.getvalue() else None

    with TemporaryDirectory(prefix="iam-coverage-") as directory:
        path = Path(directory) / "plan.json"
        write_plan(path, [role])
        zero_code, zero = check(path)
        strict_code, strict = check(path, "--require-policy")
        write_plan(path, [role, policy])
        mixed_code, mixed = check(path, "--require-policy")
        values = dict(policy["values"], policy=json.dumps({"Version": "2012-10-17", "Statement": {
            "Effect": "Allow", "Action": "*", "Resource": "*"}}))
        write_plan(path, [role, dict(policy, values=values)])
        finding_code, flagged = check(path, "--require-policy")

    if (zero_code, strict_code, mixed_code, finding_code) != (0, 2, 0, 1) or strict is not None:
        raise ValueError("unexpected review exit codes")
    if zero != dict(coverage=dict(planned_resources=1, policies_reviewed=0,
                                 resources_outside_scope=1), findings=[]):
        raise ValueError("unexpected out-of-scope review")
    coverage = dict(planned_resources=2, policies_reviewed=1, resources_outside_scope=1)
    codes = [finding["code"] for finding in flagged["findings"]]
    if mixed != dict(coverage=coverage, findings=[]) or flagged["coverage"] != coverage or codes != ["IAM001", "IAM002"]:
        raise ValueError("unexpected mixed-plan review")
    return dict(status="terraform_iam_coverage_exercise_passed",
                outside_scope=dict(**zero["coverage"], default_exit=zero_code, strict_exit=strict_code),
                scoped=dict(**mixed["coverage"], exit=mixed_code, finding_codes=[]),
                flagged=dict(**flagged["coverage"], exit=finding_code, finding_codes=codes))


if __name__ == "__main__":
    print(json.dumps(run_demo(), sort_keys=True))
