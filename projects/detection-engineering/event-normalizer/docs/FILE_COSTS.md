# Measure the complete plain/gzip file command

The existing [throughput benchmark](THROUGHPUT.md) measures prebuilt Python
mappings. It excludes JSON and file work. This separate command measures the real
saved-file normalizer, including private output publication. Prepared with Codex assistance.

## Run locally

Use Python 3.11 or newer on Linux or macOS. No package or service is needed from
this project directory:

```bash
PYTHONPATH=src python -m event_normalizer.file_benchmark --events 50000 --rounds 3
```

Zeek is the default. To exercise nested synthetic Suricata EVE alerts instead:

```bash
PYTHONPATH=src python -m event_normalizer.file_benchmark \
  --workload suricata --events 25000 --rounds 3
```

Only these two fixed names are accepted. Suricata fixtures vary UTC timestamps,
documentation addresses/ports, flow IDs, severity and nested alert metadata. They
are not real rule hits or malicious-traffic captures. The same byte guard, child,
publication and parity checks apply. No ATT&CK mapping or default budget changes.

For a private retained JSON report:

```bash
review_dir=$(mktemp -d)
chmod 700 "$review_dir"
PYTHONPATH=src python -m event_normalizer.file_benchmark \
  --events 50000 --rounds 3 --output "$review_dir/file-costs.json"
```

Inspect the report, then remove that temporary directory when finished. The command
replaces a regular report only after the complete measurement succeeds. Failed
generation, children or publication leave an earlier report intact under the
existing atomic publisher's ordinary failure guarantees. Symlink/special leaves
reject. Trusted output ancestors and cooperative local writers remain required;
no concurrent-writer fencing or power-loss durability claim.

After an optional editable package installation, `security-event-file-benchmark`
is the equivalent entry point. The module command above needs no installation.

## What runs

The parent streams deterministic selected fixtures into one private plain
file and one gzip file containing identical expanded bytes. Addresses come from
documentation ranges. Gzip uses an empty filename, fixed timestamp and level 6.
The shared normalizer produces an expected complete output digest during fixture
generation. This checks consistency, not independently established detection accuracy.

Each format/round launches a fresh fixed child using the current interpreter and
the same package location. The timer encloses the actual normalizer file command:
input opening and format detection, expanded-byte checks, gzip/UTF-8/JSON decoding,
normalization, JSON serialization, output writing, flush, fsync and replacement.
Wall time and process CPU time are recorded separately. Fixture/reference building,
interpreter startup/imports and complete output verification are outside those timers.

The child checks output event count and hashes every output byte. The parent also
checks the retained file's byte count and digest against the shared reference.
A mismatch or failed child rejects the entire measurement. Only the JSON report
is returned or retained; generated inputs and normalized files are removed.
Format order alternates across rounds. No source path, hostname or process ID is
included in the report.

The run is bounded to 100,000 events, ten rounds per format and a selected expanded
input budget of 1 byte to 64 MiB. Default budget is the normalizer's existing 16 MiB.
Use `--max-input-bytes` explicitly if a larger synthetic workload needs it. Workload
generation checks the budget before launching any child. Each child has a 60-second
timeout. These are benchmark bounds, not output disk quotas or hostile-code isolation.
The command does not ingest caller-supplied telemetry or contact a network service.

## Memory and timing limits

`peak_rss_bytes` is the process-lifetime high-water mark reported after verification,
including launch context before exec, imports, normalization and verification. It
is not incremental memory or normalizer-only memory and is not a memory quota.
The [Linux API manual](https://man7.org/linux/man-pages/man2/getrusage.2.html)
defines its native value in KiB and notes that usage survives exec. The conversion
multiplies by 1,024. Apple's [published XNU manual](https://github.com/apple/darwin-xnu/blob/main/bsd/man/man2/getrusage.2)
uses bytes. Native validation in this change was on Linux; macOS execution remains
unmeasured. Other platforms reject instead of inventing units.

Fixture creation warms storage caches, and cache state remains uncontrolled.
Measurements include this host's temporary filesystem and fsync behavior. They do
not establish cold-storage performance, physical-media durability or production
capacity. Parent generation/reference costs, correlation, report replay, ATT&CK
mapping, sensors, concurrency and other workloads are unmeasured. A flat process
peak on a small workload does not establish that arbitrary inputs use constant memory.

## Recorded evidence

The [December 13, 2026 report](../benchmarks/2026-12-13-file-normalization.json)
retains all six native samples for 50,000 events per format/round. It records input
sizes/digests, complete output digest, timings, peak process memory, Python, zlib,
OS/architecture and reported CPU count. All output bytes matched the shared reference.
No timing or memory values were injected into this recorded run. This is one local
measurement, not a reason to change the default expanded-byte budget.

The retained Linux run used CPython 3.12.16 and zlib 1.3.2. Expanded input was
9,863,800 bytes; gzip input was 764,511 bytes. Rounded observations:

| Encoding | Median timed wall seconds | Median events/second | Maximum whole-process peak MiB |
| --- | --- | --- | --- |
| Plain | 1.237 | 40,431 | 14.875 |
| Gzip | 1.338 | 37,373 | 14.875 |

The JSON contains unrounded samples. These observations do not establish a stable
format performance difference or constant-memory behavior for other inputs.

The [Suricata report from the same date](../benchmarks/2026-12-13-suricata-file-normalization.json)
retains six measured samples of 25,000 nested EVE alerts. Input was 9,573,369 expanded
bytes and 439,799 gzip bytes. Plain median wall time was 1.449 seconds, gzip 1.640
seconds; maximum whole-process peak was 14.75 MiB. All complete output bytes matched
the shared reference. It used CPython 3.12.16, Linux x86_64 and zlib 1.3.2.
The run started after tests completed. The two retained reports have different event
counts and structures and do not establish a relative parser speed or capacity.

Run the project regression suite:

```bash
python -m unittest discover -s tests -v
```

Tests exercise real children and files for parity, publication, invalid tails and
gzip checksums. Separate explicit failure injections cover invalid worker summaries,
timeouts, bounds and cleanup. They do not create performance results.

Next: select additional representative owned workloads, storage conditions and
resource constraints before proposing an input-budget change.
