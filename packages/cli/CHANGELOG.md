# Changelog — @typedstandards/cli

Factual record of what changed per published version. Check numbers (#1–#17)
refer to the Typed Standards specification §9.2 verification sequence.

## 0.7.0 — 2026-12-29

**A minor bump**: `verify` and `view` give another lifecycle status for some records, and `verify` reads the
view's `lifecycle` member. The section numbers are the specification's.

- **Check #10, a package that names no signer (§8.10.1):** `verify` and `view` count a carried `withdraws`,
  `reinstates`, `supersedes` or `revises` that the record's own key signed, whatever signer it names. A trust
  registry carried in the file gives no name. A package that names a signer reads as before.
- **Check #10, the view's `lifecycle` member (§8.10.4):** `verify` reads it when the view carries no `withdraws`,
  `reinstates` or `supersedes` that names the record. A withdrawal it states gives the status, with
  `lifecycle.source` `legacy-columns` in `--json`, and one line on stderr says that no signature covers the status.
  The exit code does not change.
- `verify` exits 2 on a `lifecycle` that is not an object, or whose `withdrawnAt`, `withdrawnReason`,
  `reinstatedAt` or `reinstatedReason` is not a string. `null`, for the member or for one of these fields, reads as
  absent. The member was not read before.
- `@typedstandards/verify-core` moves to `^0.20.0`.

## 0.6.1 — 2026-12-29

**A patch**: `verify` reads some `null` members on which it exited 2. No command, option or printed field is added.

- The statuses on which `verify` exits 1 are read from verify-core's `REJECTING_RESULTS`, the table of
  specification §9.1.1, and check #7's from its `RFC3161_REASON_STATUS`. They are the statuses 0.6.0 fails.
- `verify` reads a `null` member as a missing one in a signature's `kid` and in a view's `rfc3161Timestamp`,
  `rekorEntryId`, `rekorInclusionProof` and `rekorEntryBody`. Any other value of the wrong type exits 2, as before.
- `@typedstandards/verify-core` moves to `^0.19.0`.

## 0.6.0 — 2026-12-28

**A minor bump**: `verify` reads new fields and prints new ones, and it exits 1 on some records on which it
exited 0. `sign` and `view` verify a record before they print, so they follow. The README's table lists every
status that fails; the section numbers here are the specification's.

- **Records that exited 0 and now exit 1:**
  - **Check #2 (§8.3.1):** a `signature`, `publicKey` or `algorithm` not in the form the specification gives.
  - **Check #5 (§8.3.3):** a carried `trustRegistry` that does not list the signing key, gives it a status the
    specification does not define, or lists it as `deprecated` when no proved time is earlier than
    `deprecatedAt`. The record's own `metadata.createdAt` was compared before, and is not a proved time.
  - **Checks #5 and #14, for a signature that names no key id:** the signing key is looked up in a carried
    `trustRegistry` by its `publicKey`. An entry that refuses the record under a key id refuses this one too.
  - **Check #8:** a carried log proof, supplied in full, that does not hold for the record.
  - **Check #10 (§8.8.1):** a carried attestation that names the record, with a signature envelope that is
    empty.
- **Records that exited 1 and now exit 0:** a timestamp carried as a token alone (check #7), and two forms of
  `contentHash` (§8.2, check #4): an empty object, which is reported, and an object whose `sha256` is the
  content's and which has another member whose value is not a string.
- **`verify` reads the log's time from a view**: `rekorIntegratedTime`, `rekorSignedEntryTimestamp` and
  `rekorLogIndex`. A log time that is not proved refuses nothing, and stderr says it is not used and why.
- **`rekorInclusionProof` may be a JSON object**; one exited 2 before, and only JSON text was read.
- **A `reinstates` that does not name the latest withdrawal before it does not lift it (§8.10.1).** The record
  stays `withdrawn`, and stderr reads `reinstatement_unmatched (attention)`.
- **A withdrawal by the record's signer with a `createdAt` that is absent or is not an RFC 3339 date-time
  stands (§8.10.1).** The record reads `withdrawn`, whatever `reinstates` or `supersedes` it also carries. A
  `reinstates` with such a `createdAt` lifts nothing and reads `reinstatement_unmatched (attention)`.
- **A failing signature's status is the reason**, for example `signature_malformed`, where it was `false`.
- **`checks` in `--json` has three new fields** from verify-core: `rekorCheck`, `rekorTime`, and
  `signatureFailReason` when the signature fails.
- **One attestation alone with an empty `signature` or `publicKey` exits 1**; it exited 2.
- **A package or a carried attestation that holds a surrogate code point without its pair exits 2** with that
  reason. On the RFC 8785 chain it exited 4; on the pre-v0.1 chain it exited 0 or 1.
- `@typedstandards/verify-core` moves to `^0.18.0` and `@typedstandards/produce-core` to `^0.11.0`.

## 0.5.0 — 2026-12-27

**A minor bump**: `attest` signs a new type, `verify` takes a new input, and `verify`, `sign` and `view` exit 1
on some records on which they exited 0 (the first and third entries). No dependency range changes.

- **`verify` follows checks #14 and #15 of the specification (§9.2, §8.3.3). Some records that
  exited 0 now exit 1:**
  - **Check #15:** a record whose `metadata.captureMethod` is not in the vocabulary of its Producer
    Profile, an empty value or one that is not a string included. A profile that cannot be resolved, and
    a record with no capture method, read as before.
  - **Checks #5 and #14:** a view whose own `trustRegistry` lists the signing key as `revoked`; lists it
    as `deprecated` before the record's own `metadata.createdAt`; or records another identity for it.
- **A carried `trustRegistry` never vouches for a key.** With one that refuses nothing, the JSON and the
  exit code are what they are without it, and stderr has one more line, which says what the registry
  lists and that it adds nothing. The README lists the cases.
- **`sign` and `view` exit 1 on a record whose capture method is outside its profile's vocabulary**, since
  each verifies the record before it prints.
- **`attest` signs `attestation/reinstates/v1` (typedstandards#120).** `priorWithdrawalNodeId` is
  required, 64 lowercase hex characters, and `reason` is optional; without the pointer the command exits
  2. The rules for a `did:key` signer are the ones the other types have. The pointer is not compared with
  the withdrawals a record carries, and the README says so. An input of this type exited 2 before.
- **`verify --input` accepts one attestation, `{node, nodeId, signature}`, as `withdraw` and `attest` print
  it (typedstandards#120).** It exits 0 when nothing reads alarm, 1 for an altered node or a signature that
  does not verify, and 2 for input that is not one signed attestation. The target record is not checked, and
  the signer's authorization usually is not: `notChecked` in the JSON and `not checked offline:` lines on
  stderr say which. Such an input exited 2 before.
- **The JSON for a record or a commitment view keeps its shape**, and carries no `notChecked`. The error for an
  input `verify` does not recognize now names the attestation as well.

## 0.4.2 — 2026-12-23

**A patch**: no new command or option. `-` now reads some pipes on which the command exited 2, and the
help text and two error messages are reworded (below). No other input, output or exit code changes.

- **`@typedstandards/verify-core` moves to `^0.17.1`; it was `^0.17.0`.** An install takes verify-core
  0.17.1, whose CHANGELOG states its check #5 rule for the time of a transparency-log entry.
- **`-` reads standard input to its end (typedstandards#138).** `--input -` on a pipe exited 2 with
  `cannot be read: EAGAIN: resource temporarily unavailable, read` when the pipe was empty before its
  writer was done, as happens on a document of a few hundred kilobytes. The Node entry now waits and
  reads again. A path, a redirected file and empty standard input are read as before.
- **The README states what `view --attestation` accepts (typedstandards#150).** It carries a node of any
  type except `corroborates`, `contradicts` and `endorses`; the README listed four accepted types and two
  refused ones. It also says which types no command here signs, and that the signer of a carried
  `publishes` or `locatedAt` node is not read. A test pins the accepted and refused types. `view` is
  unchanged.
- **The help text and the errors for a malformed node describe `view --attestation` as the README does
  (typedstandards#214).** The help named "the lifecycle attestations given"; it now says a signed
  attestation node, `{node, nodeId, signature}`, of any type except `corroborates`, `contradicts` and
  `endorses`. The errors, which `verify` also prints for a view's `lifecycleAttestations`, state that
  shape and no longer name `withdraw` and `attest` as its source. What each command accepts and its exit
  codes are unchanged.
- **`engines.node` is `>=22`; it was `>=20.19`.** The requirement comes through
  `@typedstandards/verify-core`, whose dependency `canonicalize` requires Node 22, so the earlier
  statement was false (typedstandards#165, #110). The README's install section states the floor.

## 0.4.1 — 2026-12-21

The A4 release (npstorey/civic-ai-tools#346). **A patch**: its one change is the move to
`@typedstandards/verify-core` `^0.17.0`, through which it takes verify-core's
`ai-assisted-analysis/civicaitools-v2` subtype row.

## 0.4.0 — 2026-12-03

**A minor bump**: a new command. It is to depend on the `@typedstandards/produce-core` release that
exports `buildHostNode` and the `@typedstandards/verify-core` release that exports `CONTENT_HOST`.

- **`declare` signs a host's declaration (hub ADR-0040; spec §8.15).** It takes `hostIdentifier`,
  `signer` and the declaration's optional fields as JSON, builds the `content/host/v1` node with
  produce-core's `buildHostNode`, fills `packageId`, `createdAt`, `signingKeyId` and
  `signer.identifier` as `sign` does, verifies the result offline, and prints
  `{package, envelopeHash, signature}`. An unknown key exits 2 and names it; a field produce-core
  refuses exits 2 with its message. `declare` reads the signing seed, as `sign`, `withdraw` and
  `attest` do, and the missing-seed message names it.
- **`view` of a host declaration requires `--trust-registry-url`**, whatever the signer: the file a
  host serves at `/.well-known/typed-host.json` names its trust registry (ADR-0040 §C). A missing flag
  exits 2. Views of other records are unchanged.
- **The README documents the commands a host runs**: declare, view, verify, and a withdrawal under the
  declaration's own key, carried in `lifecycleAttestations`.

## 0.3.1 — 2026-11-02

The R11 fix round (npstorey/civic-ai-tools#294, its cold read's finding F1). **A patch**: one stderr line
and the docs name what offline verification leaves unchecked. No export, input, stdout or exit code changes.

- **The not-checked line names the log's copy of the entry.** On a commitment view that carries a log entry
  id, `verify` prints `not checked offline: the log's copy of entry <id>`. 0.3.0 printed
  `not checked offline: log entry <id> against this record's hash`, and its README and its entry below said
  that checking that the entry records this record's hash needs the log. It does not: verify-core 0.15.1's
  check #8 checks offline that the carried entry body records this record's hash, and reads
  `inclusionVerified` false when it does not. What offline verification does not check is the log's own copy
  of the entry under that id. `--json` still shows `checks.rekorVerified` `null`.
- **`@typedstandards/verify-core` `^0.15.1`** (was `^0.15.0`): 0.15.1 is the first version whose check #8
  makes that check, so the line and the README hold under every version the range admits.

## 0.3.0 — 2026-11-02

The R11 release (npstorey/civic-ai-tools#294). **A minor bump**: `verify` takes a new input, the
commitment view a host serves, and a new flag, `--package`. No export changes.

- **`verify` reads the commitment view a host serves (typedstandards#166, ruling A).** That is
  produce-core's `buildCommitmentView` with the keys a host adds; 0.2.2 exited 2 on it, and on
  every bundle host-core serves beside a registry (`trustRegistry`).
  - Check #7 reads the view's RFC 3161 token, and check #8 its transparency-log inclusion proof
    and entry body; verify-core checks both offline. Their tiers are copied from
    typedstandards.org's `TIMESTAMP_SIGNALS`, `TIMESTAMP_FAILURE_CLASS` and `REKOR_SIGNALS`, and
    the parity test compares them. A token that does not verify for the package reads alarm, so
    such a view exits 1. An inclusion proof that does not verify, or a log entry named with no
    proof, reads attention.
  - The view's log entry id (`rekorEntryId`) is not passed to verify-core: checking that the
    entry records this record's hash needs the log. `verify` prints
    `not checked offline: log entry <id> against this record's hash`, and `--json` shows
    `checks.rekorVerified` `null`.
  - Accepted and not read: `signerIdentity`, `trustRegistryUrlLegacy`, `trustRegistry`,
    `evidenceProtocolVersion` (the prior-era name of `protocolVersion`), and a carried
    attestation's `hasTimestamp` and `hasRekor`, which are removed before the node is read. No
    reading and no output field derives from them.
- **`--package <file>`** names the package's file when the view does not carry it inline. With a
  view that carries a package, or with what `sign` prints, it exits 2.
- **Unchanged:** every input 0.2.2 accepted (what `sign` and `view` print, the publish script's
  fixture, a website layout node document, and a host-core bundle served without a registry)
  gives the same stdout, stderr and exit code; `src/no-change.test.ts` holds them to what 0.2.2
  printed. The refusals' messages are reworded to name the commitment view.

## 0.2.2 — 2026-10-30

The R10 release (civic-ai-tools#289). **A patch**: no new export. It moves to
`@typedstandards/verify-core` `^0.15.0`, through which check #16 reads `ok` for `datHere` under
`ai-assisted-analysis/civicaitools-v1`, and it reads check #17.

- **`verify` reads check #17, the content-profile system prompt (hub ADR-0038 §6).** One reading,
  `#17 systemPrompt`, at the tier typedstandards.org gives it: `ok` verified, `not_applicable`
  normal, `skillText_absent` attention. An attention reading prints and does not fail `verify`,
  so no record that verified before fails now. The table is copied from the site's
  `SYSTEM_PROMPT_SIGNALS`, and the parity test compares the two tier by tier.

## 0.2.1 — 2026-10-16

The W5 release (civic-ai-tools#260, shipped in #147). **A patch**: no new export. It moves to
`@typedstandards/produce-core` `^0.9.0` and `@typedstandards/verify-core` `^0.14.0`, through which
check #12 reads `ok` for a `content/layout/v1` node, and it refuses a JSON text that repeats a member
name (below).

- **A JSON text that repeats a member name within an object is refused (typedstandards#145;
  specification §8.2, §9.2 check #1).** `readJson`, the one reader of every JSON file the
  commands take, parses with verify-core's `parseStrictJson`. The refusal covers
  `verify --input` (the record or bundle), `view --signed` and each carried node it reads
  (`--attestation`, `--withdrawal`), and the producer inputs of `sign`, `withdraw` and
  `attest`, whose values would otherwise be signed with one occurrence dropped. It exits 2
  with `<flag> <path> is not I-JSON (RFC 7493): the member name "<name>" is repeated in the
  object at JSON Pointer "<pointer>"`; a record is not reported `altered`, since no hash is
  computed. A text with no repeated name is read exactly as before. verify-core 0.14.0 exports
  `parseStrictJson`.

## 0.2.0 — 2026-09-27

The core-minors release (typedstandards#113, shipped in #114, #115, #116, #117 and #118). **A minor
bump** — `attest`, `view --attestation`, `vcsRef` and raw-bytes/v1 by reference, over
`@typedstandards/produce-core` `^0.8.0` and `@typedstandards/verify-core` `^0.13.0`. One behaviour
change from 0.1.0, the rule a file signed by reference defaults to, is recorded below.

- **A lifecycle attestation moves status only when its signing key is bound to the signer it names
  (typedstandards#113).**
  - `withdraw`: a `did:key` signer identifier must be derived from the seed, as check #14 requires of
    `sign`; a `did:key` naming another key fails verify-before-print, exit 1 with nothing on stdout.
    Any other identifier prints; a verifier binds it only through the target record's own signing key
    or a trust registry fetched from its declared URL.
  - `view` and `verify` resolve carried lifecycle attestations with the record's own signing key, as
    verify-core's `verifyLifecycleChain` now binds them: a node whose key is not bound stays in the
    chain and does not move the record's status.
- **`view` carries a `superseded` status (typedstandards#113, G0 D2)** into the view's `lifecycle`,
  with `supersededAt` and `successorNodeId`, when a carried `supersedes` signer-matches the record.
- **`verify` reads each carried lifecycle node's signer (typedstandards#113, G0 D6 as corrected).** For
  a `withdraws`, `reinstates`, `supersedes` or `revises` node that is intact and validly signed:
  `authorized` (verified); `other_signer`, a third party's event (normal); or
  `publisher_key_unbound`, an event naming the record's signer under a key not bound to it
  (attention, printed on stderr, exit 0). The tiers are copied from typedstandards.org's
  `ATTESTATION_AUTHORIZATION_SIGNALS`.
- **A carried lifecycle node that lacks a required payload field moves no status (typedstandards#113,
  spec §8.12.3).** `view` and `verify` resolve the chain with verify-core's `verifyLifecycleChain`, so a
  `withdraws` with no `reason`, a `reinstates` with no `priorWithdrawalNodeId`, or a `supersedes` or
  `revises` with no `successorNodeId` stays in the chain and does not move the record's status. Each
  such field gets a reading naming it. On a node that names the record's signer it reads `attention`,
  and `verify` (and `view`) prints it on stderr, for example
  `#10 lifecycleAttestations[0].reason: missing_required_field (attention)`, and exits 0. On a third
  party's node it reads `normal`, as any third-party event does, and nothing is printed (the owner's
  correction at the P5-fix gate, per G0 D6 as corrected). The tiers are copied from
  typedstandards.org's `LIFECYCLE_ATTESTATION_MISSING_FIELD_SIGNALS`. Each lifecycle view in
  `verify --json`'s `lifecycle.chain` gains `missingFields`.
- **`attest --input <file|->` (typedstandards#113, G0 D10 as corrected)** signs an
  `attestation/supersedes/v1`, `revises/v1`, `corroborates/v1` or `contradicts/v1` from one JSON
  object: `type`, `targetNodeId`, `signer` and the type's §8.12.1 payload (`successorNodeId`; or
  `scope` and an optional `reasoning`, a string or an object). Each type takes only its own fields,
  and any other key exits 2 naming it; `withdraws` stays `withdraw`'s, and `endorses` is refused
  (G0 D1). It fills `packageId`, `createdAt`, `signingKeyId` and `signer.identifier` as `withdraw`
  does, and verifies the node with verify-core's `checkAttestationNode` before printing
  `{node, nodeId, signature}`: integrity and the signature must hold, and a `did:key` identifier the
  seed does not derive exits 1 with nothing on stdout. A reading other than `authorized` prints on
  stderr at its tier and exits 0.
- **`view --attestation <file>...`** carries any lifecycle node (`withdraws`, `reinstates`,
  `supersedes`, `revises`) into `lifecycleAttestations`. `--withdrawal` stays as an alias, and both
  may be given together. A `corroborates` or `contradicts` node given to either exits 2 (G0 D6).
- **`sign` signs `vcsRef` (G0 D7)** on an input with a `type`: `repoUrl` and `commitSha` required,
  non-empty strings; `path` and `ref` optional strings; any other key exits 2 naming it. A `vcsRef`
  on an input with no `type` exits 2. This replaces 0.1.0's refusal of `vcsRef` by name.
- **`sign --output-file --output-url` under `raw-bytes/v1` (G0 D8).** A file signed by reference on
  an input with a `type` may name `raw-bytes/v1`, which 0.1.0 refused; `contentHash.sha256` is then
  the hex of the BlobRef's `ref`, the file's SHA-256. An input naming another rule keeps it.
- **Behaviour change from 0.1.0: the rule a file signed by reference defaults to.** In 0.1.0, a
  typed input signed with `--output-file --output-url` and no `contentCanonicalization` was signed
  under `legacy-json/v1`, produce-core's default. In 0.2.0 it defaults to `raw-bytes/v1`, as a file
  signed inline does, so the same input and file produce a different envelope and envelope hash.
  An input with no `type` is unchanged: it is signed on the legacy chain, which carries no rule.

## 0.1.0 — 2026-09-26

The first release (typedstandards#109): a command line over
`@typedstandards/produce-core` `^0.7.0` and `@typedstandards/verify-core` `^0.12.0`,
its only runtime dependencies.

- **`sign`** builds and signs a record from an envelope input (produce-core's
  `EnvelopeInput`, as JSON). The output is the input's own, a file inline under
  `raw-bytes/v1`, or a BlobRef to a file. It fills `packageId`, `createdAt`,
  `signingKeyId` and `signer.identifier` only when absent, refuses a key produce-core
  would drop, refuses `vcsRef` by name, and verifies its result offline before
  printing.
- **`withdraw`** signs an `attestation/withdraws/v1` on the same key path.
- **`view`** builds the commitment view a host serves, with the package inline, and
  omits `trustRegistryUrl` under a self-certifying `did:key` signer.
- **`verify`** runs verify-core's checks offline and exits 1 on the checks
  typedstandards.org's verifier reads as alarm; `--json` prints every check and the
  lifecycle resolution.
- The signing seed comes from `TYPEDSTANDARDS_SIGNING_SEED_B64` only. No command
  makes a network request or writes a file. Exit codes: 0 ok, 1 verification failed,
  2 usage or input, 3 seed missing or malformed, 4 internal.
- Replays every envelope case of produce-core's `reference-golden.json`, and its
  withdraws case, byte for byte through the built binary.
