# Roadmap

The backlog is ordered to produce complete, reviewable systems instead of many disconnected demos. A milestone is complete only when its behavior, tests, documentation, and limitations agree.

## Milestone 1: Detection event pipeline

- [x] Define a normalized event model.
- [x] Parse representative Suricata EVE alert records.
- [x] Parse representative Zeek JSON connection records.
- [x] Validate timestamps and network ports.
- [x] Add a JSON Lines command-line interface.
- [x] Add deterministic fixture files and golden-output tests.
- [x] Publish normalized JSONL files only after complete validation, preserving the
  prior output on malformed tails and ordinary I/O failures. Lines are bounded;
  stdout/API streaming remains incremental and can retain a prefix. No total disk
  quota, concurrent-writer fencing or power-loss durability claim is made.
- [x] Accept saved plain/gzip JSONL in normalization, correlation and report replay.
  Native gzip checks reject truncated/invalid streams and bad checksums. Complete
  normalization publication preserves prior output on failure; streaming stdout
  can retain a prefix. References remain decompressed-line/canonical-event claims,
  not compressed-byte pins. File commands now default to a 16 MiB total expanded-byte
  budget, with an explicit selection up to 1 GiB. Exact limits still verify gzip
  footers; all members and blank lines count. Text stdin/stream APIs keep their
  existing incremental contracts. No output disk quota or CPU deadline is claimed.
- [x] Map selected events to MITRE ATT&CK techniques without overstating confidence.
- [x] Add correlation for repeated connection attempts in a bounded time window.
- [x] Retain complete correlation reports through an explicit output path. The
  existing atomic publisher preserves a prior report on malformed input, gzip or
  budget rejection and ordinary publication failure. Input/output aliases reject;
  stdout remains available. No concurrent-writer fencing or power-loss durability
  is established.
- [x] Measure throughput and document the test environment.
- [x] Measure complete plain/gzip normalization and publication in fresh child
  processes using bounded synthetic fixtures. Retain every wall/CPU/peak-RSS sample
  and verify full normalized-byte parity. Cache, process-lifetime memory and shared
  reference limits remain explicit; no default budget or capacity claim changes.
- [x] Retain and reproduce a complete review from one saved plain/gzip Zeek text
  connection log. The original byte digest and decompressed text-line references
  remain linked to unchanged normalization/correlation rules. This is a bounded
  offline handoff, not a Zeek deployment, source authentication or detection-accuracy result.

- [x] Bind one original plain/gzip JSONL file to a complete correlation review.
  Replay independently checks the input and report byte pins and reproduces every
  finding. A recipient can now trace a finding line to its exact original
  UTF-8 bytes without exporting unrelated records. Event equality still does
  not imply original-file identity.

- [x] Expose existing saved JSONL and Zeek text review/replay from the repository
  root with explicit format, scope and independent input/report pins. Plain/gzip
  private reports retain project-byte compatibility. This adds navigation and
  complete retained-file commands, not new detector rules or sensor validation.
  Both formats now trace a cited original line to exact private UTF-8 bytes after
  complete report reproduction. Text traces use original line numbers and preserve
  CRLF endings; converted event positions do not authorize unrelated extraction.

## Milestone 2: Aegis authorization core

- [x] Write a scoped threat model for tool-using AI agents.
- [x] Implement signed request verification with timestamp and nonce validation.
- [x] Create OPA policies for least-privilege tool access. Native OPA 1.21.2 agrees
  with all eight reviewed fixtures and passes the combined signature/policy regression
  suite. See the recorded binary and policy digests in the Aegis validation guide.
  This establishes local conformance, not a deployed OPA service or exhaustive proof.
- [x] Add replay, privilege-escalation, malformed-signature, and clock-skew tests.
- [x] Produce an append-only audit record format and integrity checks.

## Milestone 3: AWS security baseline

- [x] Document a zero-surprise cost model and teardown procedure.
- [x] Define an offline IAM identity policy review for broad Allow permissions and
  explicit MFA conditions on IAM and role-assumption actions. This is not a live IAM
  simulation and does not verify MFA enrollment.
- [x] Review embedded IAM policies in a bounded CloudFormation JSON subset. YAML,
  intrinsic-function evaluation, trust policies, and effective permissions remain out
  of scope.
- [x] Review planned IAM policies in a bounded Terraform plan JSON subset. The local
  parser covers two managed AWS IAM policy resource types and nested modules. It does
  not parse Terraform configuration, trust policies, attachments, or effective access.
  A separate private retained review now binds exact saved-plan bytes, independent
  scope/policy requirements and a current-source fingerprint. Complete recipient
  replay preserves coverage counts and all findings; no live AWS access is involved.
- [x] Add bounded CloudTrail-oriented triage rules using synthetic JSON Lines events.
  Current rules are triage signals, not proof of account compromise.
- [x] Create an offline account-compromise triage and response-planning runbook.
  Local fixture commands are validated; live containment and recovery remain untested.

- [x] Combine multiple explicitly supplied CloudTrail files into one private,
  recipient-account-scoped case. Exact normalized copies across sources count once,
  conflicts reject the collection, and receipts/source-record references feed triage
  and login correlation. Recipient reproduction now checks every retained field
  against original ordered bytes and independently supplied account/context/settings,
  returning a minimized unsigned summary. Historical model replay, source authentication
  and live account collection remain unfinished; no response action is performed.
  A separate private archive now retains the exact case, ordered originals,
  recipient settings and an allowlisted source snapshot. Verification reproduces
  after removing separate originals, under an independent archive pin and matching
  trusted checkout. Verified restoration now writes the exact case and ordered
  source bytes to a new private directory, then checks the written bytes. Archived
  source is never restored as code or executed. Directory publication is not atomic;
  encryption and supported historical model dispatch remain unfinished.

## Milestone 4: Safe asset intelligence

The separate source-constrained host table now checks the pinned ordered originals,
identifier grants and capture bounds before exporting every group. Recipient replay
regenerates the whole CSV and preserves unresolved conflicts. Enrollment, collection
truth, physical identity and accepted ownership remain unfinished.

- [ ] Define fixture-based asset and finding schemas. The first bounded DNS observation
  contract and exact hostname-scope policy now work with synthetic fixtures. The first reviewed address-mismatch finding and review-team contract now work.
  Broader finding and accepted-ownership contracts remain unfinished.
  A separate mock host-observation schema now supports explicit namespace/scope,
  strong identifier claims, source references and identity-conflict findings. It is
  not a general finding taxonomy, authenticated inventory or accepted ownership.
  A private CSV export now regenerates the host review from original sources and
  preserves one row per group, conflict links and source-row observations for table
  review. It does not accept an unverified incoming report or select source truth.
- [ ] Normalize and deduplicate discoveries from multiple mock sources. Saved DNS
  snapshots now normalize hostnames and IP addresses, reject ambiguous duplicate rows,
  and compare address sets with source row references. Saved Zeek DNS JSON can supply snapshots for one explicit address family, with
  latest transaction selection and omission reasons. Two to eight aligned saved
  snapshots can now be grouped by exact normalized hostname and complete address
  set, preserving conflicting sets, missing inputs and source-row references.
  Byte-identical snapshots are flagged; byte difference is not source independence.
  This does not select ground truth or implement general asset identity.
  A separate two-to-eight-source mock host review now groups equal EC2 ARN/hardware
  claims only when the entire connected candidate component has no contradictory
  identifier kind. Transitive conflicts retain individual observations and a linked
  finding. IP/hostname alone never merge records. General temporal entity resolution,
  independently enrolled source authority and native collectors remain unfinished.
  A separate saved osquery `system_info` adapter now checks a separately pinned
  collection-context file and original export digest before projecting UUID/hostname
  claims into this review. It preserves raw/derived digest and row lineage, rejects
  ambiguous UUID rows and keeps unselected columns out of output. This is not a
  live collector, source enrollment, authenticated capture time or coverage proof.
  A recipient can now reproduce the complete saved-osquery review and native row
  lineage from independently selected report/context/raw-export/ordered-peer pins
  and namespace/scope. Changed or omitted fields reject even with a recomputed
  report digest. This does not authenticate collection or change identity grouping.
  A separate source-constrained host review now requires pinned ordered originals,
  permitted identifier kinds, observation windows and cross-source capture skew
  before grouping. This enforces reviewed supplied claims, not authenticated source
  enrollment, real collection coverage or trusted clocks.
  A separate per-source Ed25519 review now requires an exact independently pinned
  enrollment, complete signed source set and unchanged requirements before the same
  grant/time/grouping checks. Each source has its own enrolled key; conflicts remain
  unresolved. Physical collector identity, independence, truth and fresh policy
  distribution remain outside that verification.
  File-based claim preparation now supports protected local raw seeds and verifies
  every enrolled signature and constrained original before publishing a bundle.
  A temporary CLI exercise reaches report creation and recipient reproduction.
  Operational key provisioning, source truth and current enrollment distribution
  remain external; this does not complete accepted ownership.
  CSV export and complete recipient replay now reuse the same per-source signature
  checks and independently selected context, retaining every group and explicit
  limits on source truth, collector independence and current-policy claims.
  A recipient can now reproduce every field of that authenticated review from the
  originals and independently selected report/context pins and review instant.
  This checks historical selected-claim consistency, not current authorization or
  freshness of the enrolled-source policy.
  A separate signed source-policy update workflow now selects one pinned local
  recipient head, requires exact sequence/predecessor advances and reviews sources
  under that selected revision. Native concurrent processes have one winner for
  the same old pin. Expired heads can refresh but cannot authorize review.
  CSV export and recipient replay now use that exact selected state, issuer and
  update revision before source-claim validation. Every group remains visible.
  A successor changes the table binding even when authority bytes stay the same;
  revoking updates reject the old bundle. This does not establish global freshness.
  A separate issuer handover now requires an active old-key certificate and a
  new-key exact successor, then advances the pinned state under its existing lock.
  Verification can replay against a retained predecessor without replacing it.
  Native competing processes have one winner. Compromised-root recovery, independent
  checkpoint delivery and global policy freshness remain unfinished.
  For the existing DNS workflow, a recipient can reproduce the complete multi-input review under independent
  report, ordered-original and scope byte pins. Input order, source-row references,
  coverage and every report field must match the current implementation. Pins need
  a separate trusted channel; source authenticity/freshness remain external.
  A single saved-log workflow now
  retains both imports and the policy review before private publication. General cross-source asset
  identity and deduplication remain unfinished.
  Retained workflow reports can now reproduce every field from separately supplied
  source logs, scope, policy and optional review inputs under the current implementation.
  A separate recipient requirements file can now require the expected address family
  and selected review layers before reproduction succeeds. Version 2 can additionally
  require scored risk and explicit team-response claims for every reproduced finding. This does not authenticate
  collection choices or implement historical model replay. A separate signed-handoff
  command now authenticates recipient requirements against a locally pinned active
  Ed25519 key, audience, validity interval and exact scope/policy byte bindings.
  Trusted key enrollment/distribution, trust-file freshness and reviewer authority
  remain separate from requirement approval. A separate reviewer-handoff verifier now
  requires an independently pinned reviewer policy and a signature for both the risk
  and team-response record of every exact finding revision. Grants bind each enrolled
  key to a finding digest and role, plus the routed team for a response. The complete
  temporary exercise uses native Ed25519 and rejects changed review claims even when
  the underlying workflow still reproduces. Human identity enrollment, policy
  distribution/freshness and accepted asset ownership remain unfinished.
- [x] Build a bounded explainable risk model for reviewed DNS mismatches, with
  explicit impact, exposure and authorization inputs, observation binding and clipping/
  band boundary tests. This is lab triage, not calibrated general asset risk.
- [ ] Create remediation prioritization and ownership workflows.
  A separate host responsibility roster now verifies an enrolled owner-key
  acceptance for an exact reproduced, conflict-free multi-source group and retains
  every pending/blocked group. Its native signed CLI exercise and recipient replay
  work locally. This is selected review responsibility, not accepted operational
  asset ownership, human enrollment, exclusive assignment or remediation.
  A separate native SQLite host journal now records exact-review assignments and
  operator-selected owner/key policy replacements under atomic predecessor checks.
  Current retries are idempotent; competing native processes have one local winner.
  A separate version-2 profile now requires an enrolled old-owner transfer consent
  for the exact predecessor and reproduced successor acceptance. Its native exercise
  rejects unsigned transfers, verifies both signatures and retains their digest link.
  Competing native processes have one local winner; version-1 journals stay separate.
  File-based version-2 commands now reproduce a pinned candidate before old-owner
  signing, then apply the consent and retain a receipt. A complete temporary native
  CLI exercise and copyable operational commands are available. A separate complete
  logical-history checkpoint now checks every ordered event against an independent
  pin and rejects an older valid copy relative to the selected state. It does not
  enroll the journal or establish checkpoint freshness. Standalone release,
  journal enrollment, protected checkpoint distribution and global exclusivity remain
  unimplemented. This does not complete operational ownership or remediation.
  Explicit routed-team response claims now bind an exact DNS finding revision and preserve pending status.
  Optional local review queues now prioritize explicit risk bands and preserve
  unassessed work, response claims and review suggestions. Explicit enrolled-key
  acceptance of one exact review task now uses a separate signature purpose,
  independently pinned finding/team authority and a time-bounded private receipt,
  after complete recipient/reviewer verification and source reproduction. This is
  not accepted asset ownership or remediation. A separate private local SQLite
  journal now serializes fully verified acceptances for an exact audience/finding,
  rejects competing unexpired claims, handles verified replay idempotently and
  requires an explicit predecessor after expiry or exact-byte policy replacement.
  Native concurrent-connection tests establish one winner within that database.
  A separate exact-state checkpoint now binds every logical event row and detects
  rollback or changed history relative to an independently retained pin. It does not
  reverify historical signatures or establish the latest trusted checkpoint.
  A separate version-2 journal now accepts a voluntary release signed by the same
  currently enrolled acceptance key, then requires a fresh fully verified successor
  with exact acceptance/release predecessors. Version-1 stores/checkpoints remain
  separate. A separate version-2 checkpoint now binds every acceptance and release
  row in one read transaction and detects release-only rollback against an
  independently retained exact-state pin. A separate version-3 journal now persists
  a random identity and requires canonical independently pinned local enrollment
  for registration, release, summary and identity-bound checkpoints. Copies retain
  their ID; source/human identity authentication, fresh pin distribution, global
  exclusivity, administrative transfer, policy freshness and cross-team consent
  remain unfinished.
- [ ] Document explicit authorization and scope controls.

## Milestone 5: Network and malware analysis knowledge base

- [x] Turn the first network lab into a reproducible, isolated exercise. The offline
  ARP consistency review uses saved synthetic metadata and never captures or sends
  traffic. A second TCP reset review now groups saved Zeek JSON connection claims
  by responder service and exact reset state, selects one bounded strongest window,
  and retains original-line/digest evidence. It has a synthetic quickstart and
  private report retention. This does not establish reset injection, sender identity
  or a deployed sensor. Native plain/gzip Zeek text logs now feed the unchanged reset
  rules through the existing importer, preserving exact decimal timestamps and
  separate original-line references. Private reports reproduce from the exact original
  and selected settings. A separate original-text case adapter now joins the same
  application and capture claims through the unchanged native combined workflow,
  mapping finding connections back to decompressed text lines without retaining
  intermediate JSONL. It does not authenticate a sensor. Retained JSON reports now reproduce all fields from original
  source bytes and independently supplied scope/window requirements, returning
  a minimized unsigned summary. Historical model replay, source authentication
  and live sensor validation remain unfinished. A separate application-context
  workflow now joins independently pinned, time-bounded UID claims to selected
  reset evidence. All original findings remain intact; missing context is explicit
  and supplied outcomes never resolve findings or establish a reset cause. Native
  private retention and complete replay work without a live application or sensor.
  A separate saved capture-loss review now binds exact originals and peer selection,
  links measurement intervals to finding timestamps, and retains missing/no-ACK
  states beside unchanged findings. Zero loss never establishes complete capture.
  Native private retention and complete replay work with synthetic data; live
  sensor association, clock alignment and independently measured quality remain unverified.
  A combined evidence case now binds both native reviews to one original connection
  snapshot and common settings. Joint finding-connection rows retain application
  and measurement references without treating supplied claims as corroboration.
  Private retention and complete replay are available from the root exercise catalog.
  A separate private CSV now reproduces that complete case before exporting one
  minimized row per finding connection. Original line/record references and missing
  context/measurement states remain visible; addresses and UIDs are omitted.
  A private original-text handoff now carries the exact three inputs and case
  report as one pinned file. Recipient replay uses independent settings and the
  current model without extracting files or claiming source authenticity.
  The same handoff can now produce the existing minimized CSV directly after
  that replay, without writing intermediate originals. A recipient can trace
  one selected finding line to its exact saved bytes in a new private TSV.
- [x] Add a defensive signal and expected evidence for the first exercise. Findings
  link the prior and current observation lines and explicitly avoid claiming spoofing.
  Optional DHCP-aware reconciliation distinguishes an expected reassignment from an
  unexplained change and rejects ambiguous lease coverage. A bounded saved forwarding
  table can also confirm that the current MAC appeared on a named port near the
  observation without treating the export as authenticated. Two recent forwarding
  snapshots now distinguish a saved port move, a stable port, and insufficient history.
  A reviewed local expected-port policy distinguishes an allowed current port, an
  unexpected port, a missing rule, and missing recent forwarding evidence.
  Saved Linux IPv4 neighbor JSON can now be imported with explicit capture times
  into the same offline review, with unresolved rows counted separately.
  A separate bounded comparison now replays two original saved input sets, matches
  timestamp-bound mapping transitions and retains both sides' original finding and
  supporting-input references. Complete pinned replay rejects edited comparisons.
  An optional independent input inventory rejects omitted or substituted sources
  before comparison and is required again for replay of inventory-bound reports.
  Added and not-observed transitions are observation differences, not proof of new
  incidents, deletion or resolution. No live network or remediation is involved.
  Optional import receipts bind source bytes, claimed capture times, and source row
  references to generated observations, with reproduction before publication.
  A version 3 comparison replays independently inventoried neighbor receipts
  against the original snapshots and matches their generated observation bytes.
  A pinned comparison can also locate both source rows for one selected transition.
- [x] Create an inert malware behavior-report schema and bounded Python validator.
- [x] Add a bounded YARA exercise using a non-malicious text fixture. The wrapper
  requires an installed YARA CLI and does not claim that a literal match proves
  malicious behavior.
- [x] Map observed behavior to ATT&CK with confidence and evidence fields. Version 2
  keeps mappings linked to report observations and preserves version 1 compatibility.
  A bounded coverage review now reports phase/category counts and unlinked observation
  IDs without raw evidence text. Version-1 mapping coverage stays unknown, not zero.
  A separate inert-note review binds selected evidence claims to independently pinned
  text lines and quote hashes, retaining missing references as explicit review gaps.
  A recipient can reproduce the complete retained review from the independently
  selected original report, notes and reference manifest. Byte agreement does not
  establish semantic support, source truth or sample behavior.
  A private static page now reproduces that complete review before showing each
  supplied claim beside its selected original text lines. Missing references and
  unknown version-1 mapping coverage remain explicit; escaped text and bounded
  exclusive publication do not authenticate authorship or prove behavior.
  A separate supplied-response workflow now binds each explanation to exact claim
  and reference digests after complete source-review replay. Omitted claims await
  response and missing references remain gaps. Reviewer enrollment, semantic support
  and behavior remain unverified; no original report or mapping is changed.

## Definition of done for every pull request

- The change solves one stated problem.
- Relevant tests or validation commands pass.
- Documentation describes how to reproduce the result.
- Security boundaries and limitations are explicit.
- The pull request recommends one concrete next step.
