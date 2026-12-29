# Retain and reproduce a saved Terraform IAM review

The existing Terraform CLI prints findings and coverage. This separate retained
workflow adds original-byte selection, private publication and complete recipient
replay under the same policy rules. No Terraform executable, AWS credential, account
connection or resource creation is needed. Use Python 3.11+ on POSIX.

From the repository root, try the complete temporary exercise:

```bash
python projects/cloud-security/aws-cost-plan/demo_terraform_iam_review.py
```

Expect `terraform_iam_review_exercise_passed`, `policies_reviewed: 2`,
`finding_count: 0`, `received_report_reproduced: true` and
`repinned_edited_report: rejected`. The example retains and reproduces a private
report, rejects a repinned edited coverage/findings report and removes temporary
files. No findings means only that these supported policy documents produced no
current heuristic findings. It is not a clean-account or safe-permissions verdict.

## Create a private report

From `projects/cloud-security/aws-cost-plan`, select the input pin independently:

```bash
review_dir=$(mktemp -d)
input_file=examples/terraform-plan-iam.json
input_pin=$(python -c 'import hashlib,sys; from pathlib import Path; print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())' "$input_file")
PYTHONPATH=src python -m aws_cost_plan.terraform_iam_review create "$input_file" \
  --expected-input-sha256 "$input_pin" --scope synthetic --require-policy \
  --output "$review_dir/review.json"
```

Expect `terraform_iam_review_created`, coverage counts, finding count and
input/report digests. Stdout omits resource addresses, policy names, statements and
file paths. The new mode-0600 JSON contains complete findings and coverage, exact
input digest/byte count, scope, the selected policy requirement and a current-model
fingerprint. Reports and plan originals may contain sensitive operational data;
keep them outside Git and share only within the input's permitted scope. Digests
are linkable identifiers, not safe-to-publish declarations.

For permitted real evidence, select `owned` or `authorized` and independent pins
through your trusted review process. The local fixture hash above selects bytes;
it does not authenticate a source or prove authorization. Scope remains a caller
statement. Existing outputs, including symlinks, are never replaced.

## Reproduce a received report

Retain the report digest independently after reviewing its exact bytes, then use
the same independently selected scope and policy requirement:

```bash
PYTHONPATH=src python -m aws_cost_plan.terraform_iam_review verify "$input_file" \
  "$review_dir/review.json" --expected-input-sha256 "$input_pin" \
  --expected-report-sha256 REVIEWED_REPORT_SHA256 --scope synthetic --require-policy
```

Replace the placeholder with the retained digest. The report pin is checked before
parsing or replay. Input bytes must also match their independent pin before plan
parsing. Every report field must reproduce, including finding messages/locations,
coverage, selected scope/settings and model fingerprint. A filtered or edited report
rejects even after repinning. A changed original, including unused metadata or
whitespace, cannot reproduce an old report merely by updating the input pin.
JSON whitespace in the received report is not significant after its exact pin is
checked; duplicate keys, non-finite report values and changed field types reject.
Verification creates no files and does not modify the originals.

Both commands exit 1 when the reproduced review has findings, 0 when it does not,
and 2 on invalid input, failed replay or publication failure. A successful replay
with findings still returns `terraform_iam_review_reproduced`. `--require-policy`
rejects a plan containing no supported policy documents instead of presenting its
empty result as coverage. Without the flag, zero policies is explicit in coverage
and the command can exit 0. Unknown/unsupported resources stay outside scope.

## Contract and limits

Supported inputs and IAM semantics remain those of the existing Terraform plan
review: planned managed `aws_iam_policy` and `aws_iam_role_policy` resources,
including nested modules. This does not evaluate trust policies, attachments,
provider behavior, live resources or effective access. It does not alter policies
or perform remediation. `source_authenticated`, `aws_account_accessed` and
`effective_permissions_verified` remain false.

Input is bounded to 8 MiB and reports to 16 MiB; existing module/resource and policy
validation bounds still apply. Final symlinks and nonregular inputs reject. Creation
waits for full review and bounded serialization before exclusive publication.
Failures use a fixed diagnostic without private source contents or paths.

The model fingerprint covers the current bytes of `iam_policy.py`,
`terraform_iam.py` and `terraform_iam_review.py` at fixed trusted checkout paths.
It is a selected-source fingerprint, not runtime authentication or historical
model dispatch. Code changes require the matching trusted checkout to reproduce
an older report. No received source code is loaded or executed. Trust the checkout,
runtime, parent directories and cooperative writers; no power-loss durability,
concurrent-writer fencing or hostile-filesystem guarantee is made.

Validation:

```bash
python -m unittest discover -s tests -v
```

Prepared with Codex assistance and synthetic local plans. Next: add a private
per-resource coverage view that distinguishes reviewed policies from unsupported
resource types without suggesting effective-permission coverage.
