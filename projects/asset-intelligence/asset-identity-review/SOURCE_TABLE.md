# Review constrained host groups in a table

The ordinary CSV exporter reviews all supported identifier claims. Reusing it after
a source-constrained JSON review would drop the independently selected identifier
grants and capture-window requirements. This separate workflow enforces those
requirements before producing a private CSV, then reproduces the entire received
table from the same selected originals. Prepared with Codex assistance.

From the repository root, use Python 3.11+ on POSIX with the standard library:

```bash
python -m lab run asset-source-table
```

Expect `source_constrained_identity_csv_exercise_passed`, seven records, six groups,
one unresolved component, `repinned_filtered_table_rejected: true` and
`source_authenticity_verified: false`. Two conflicting group rows remain unresolved.
The temporary exercise retains no artifacts and contacts no asset or service.

## Retain a permitted review

Select the source roster, allowed identifiers, capture window and exact original
digests in a [requirements file](SOURCE_REQUIREMENTS.md). Retain its digest through
an independent trusted channel. The bundled pin below is for synthetic fixtures only:

```bash
review_dir=$(mktemp -d)
python projects/asset-intelligence/asset-identity-review/source_review_csv.py create \
  projects/asset-intelligence/asset-identity-review/examples/cloud.json \
  projects/asset-intelligence/asset-identity-review/examples/endpoint.json \
  --requirements projects/asset-intelligence/asset-identity-review/examples/source-requirements.json \
  --expected-requirements-sha256 d423c56649a7f7cfbf2972a747085612544f83d48c289ae88c419771989b661e \
  --scope synthetic --namespace synthetic-assets --output "$review_dir/review.csv"
```

The new mode-0600 CSV keeps the ordinary group, conflict and original-row fields,
then adds `requirements_sha256`, `constrained_review_sha256` and
`source_authenticity_verified`. Every group is retained, including conflicts and
records without strong identifiers. Existing CSV/JSON workflows and detector rules
are unchanged. Private cells include identifiers, addresses, capture claims and
original references. Stdout contains aggregate counts and digests, not those claims.

Requirements and every original pin are checked before source parsing/grouping.
An ungranted identifier rejects the whole export. Bounds remain two to eight
sources, 1 MiB per original, 16 KiB requirements and 32 MiB CSV. No incoming review
document is accepted as a completed check. Existing output paths are preserved.

## Reproduce a received CSV

Repeat the same ordered originals, requirements, independently selected pin, scope
and namespace. Replace `create` with `verify`, and replace `--output` with:

```text
--csv /private/review.csv --expected-csv-sha256 INDEPENDENT_CSV_PIN
```

The complete table must reproduce byte for byte. Filtering or reordering rows
fails even after changing the received CSV digest. Exit 0 means selected supplied
claims reproduce, including unresolved findings. Invalid input or mismatch exits 2
with no partial stdout. Empty inventories produce only a header; the independently
selected requirements and returned constrained-review digest remain necessary
because there are no group rows in which to carry their values.

This checks supplied byte, identifier-grant and capture-time consistency. It does
not authenticate sources or clocks, establish complete collection, physical identity,
accepted ownership or remediation. Pins require independent delivery. Use trusted
POSIX ancestors and cooperative writers; no encryption, hostile-writer isolation
or crash-safe publication is claimed. Next: build a separate enrolled-source table
only after reproducing every required signature and policy revision.
