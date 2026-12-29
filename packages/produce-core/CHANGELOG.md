# Changelog — @typedstandards/produce-core

Factual record of what changed per published version. Check numbers (#1–#17)
refer to the Typed Standards specification §9.2 verification sequence.

## 0.11.2 — 2026-12-29

**A patch**: no export, signature, type or output changes.

- `@typedstandards/verify-core` moves to `^0.20.0`, whose CHANGELOG states what it adds.

## 0.11.1 — 2026-12-29

**A patch**: no export, signature, type or output changes.

- `@typedstandards/verify-core` moves to `^0.19.0`, whose CHANGELOG states what it adds.
- `@noble/curves` moves to `^2.5.2` (typedstandards#221).

## 0.11.0 — 2026-12-28

**A minor bump**: new fields on two types and in the commitment view.

- **`parseRekorResponse` keeps the log's time and its signature over it**: `RekorResult` gains
  `integratedTime` (seconds) and `signedEntryTimestamp` (base64), each `null` when the response has none.
- **`buildCommitmentView` emits `rekorIntegratedTime`, `rekorSignedEntryTimestamp` and `rekorLogIndex`** when
  `CommitmentViewInput` gives them. A verifier needs all three to use the log's time (specification §8.3.3).
  `rekorLogIndex` is `RekorResult`'s `logIndex`, the entry's position in the whole log, not the `logIndex`
  inside the inclusion proof. A view built without them is unchanged.
- `@typedstandards/verify-core` moves to `^0.18.0`, whose CHANGELOG states what its checks read differently.
  Its `UnpairedSurrogateError` comes through the builders for an input that holds a surrogate code point
  without its pair.

## 0.10.2 — 2026-12-23

**A patch**: no export, signature or type changes.

- **`@typedstandards/verify-core` moves to `^0.17.1`; it was `^0.17.0`.** An install takes verify-core
  0.17.1, whose CHANGELOG states its check #5 rule for the time of a transparency-log entry.
- **`buildAttestationNode` refuses a type it does not emit (typedstandards#121).** It throws an `Error`
  whose message starts `buildAttestationNode:` and names the type. `EmittableAttestationType` left the
  reserved `attestation/endorses/v1` out at the type level only, so a plain JavaScript caller, or one
  using a cast, could build that node, or one of any other type. The nine emittable sub-types build as
  before.
- **`engines.node` is `>=22`; it was `>=18`.** The requirement comes through
  `@typedstandards/verify-core`, whose dependency `canonicalize` requires Node 22, so the earlier
  statement was false (typedstandards#165, #110). The README's install section states the floor.
- `@noble/curves` moves to `^2.5.1` (typedstandards#206).

## 0.10.1 — 2026-12-21

The A4 release (npstorey/civic-ai-tools#346). **A patch**: its one change is the move to
`@typedstandards/verify-core` `^0.17.0`, through which it takes verify-core's
`ai-assisted-analysis/civicaitools-v2` subtype row.

## 0.10.0 — 2026-12-03

**A minor bump**: new exports. It is to depend on the `@typedstandards/verify-core` release that
exports `CONTENT_HOST`.

- **`buildHostNode` builds a `content/host/v1` node (hub ADR-0040; spec §8.15).** New exports
  `buildHostNode`, `HostNodeError`, `CONTENT_HOST` (re-exported from verify-core) and the types
  `HostInput`, `HostNode`, `HostPayload` and `HostEvalRequirement`. The node is the structural primitive
  (`metadata`, `type`, `signer`, `contentCanonicalization`), then the §8.15.1 payload fields present, in
  table order, then `contentHash` under legacy-json/v1; its nodeId is the JCS envelope hash. No
  `targetNodeId`, no `output`. Only `hostIdentifier` is required, an `https` origin in the §8.15.1 form.
  The builder refuses, with a `HostNodeError` whose message starts `buildHostNode:` and whose `field`
  names the member, a payload that does not meet the §8.15.1 table: `hostIdentifier` missing or not in
  that form, an optional field of the wrong type, an empty `listIn` or an entry of it not in that form,
  an empty `displayName`, a `requiresAdversarialEvalOnPublication` object without each of its three
  members or with another, or a member outside the table. The values are emitted as supplied, copied.
  The reference application's documented example payload builds as written (a golden pins it).

## 0.9.1 — 2026-10-30

The R10 release (civic-ai-tools#289). **A patch**: no new export and no change to what it emits.
It moves to `@typedstandards/verify-core` `^0.15.0`, so a project that installs both resolves one
verify-core. Its re-exports from verify-core are named, so verify-core 0.15.0's new exports are not
re-exported here.

## 0.9.0 — 2026-10-16

The W5 release (civic-ai-tools#260, shipped in #146). **A minor bump**: new exports. It depends on
`@typedstandards/verify-core` `^0.14.0`, which exports `CONTENT_LAYOUT`.

- **`buildLayoutNode` builds a `content/layout/v1` node (hub ADR-0034; spec §8.14).** New exports
  `buildLayoutNode`, `CONTENT_LAYOUT` (re-exported from verify-core) and the types `LayoutInput`,
  `LayoutNode`, `LayoutPayload`, `LayoutDisclosure` and `LayoutSteps`. The node is the structural
  primitive (`metadata`, `type`, `signer`, `contentCanonicalization`), then the seven §8.14.1 payload
  fields in table order, then `contentHash` under legacy-json/v1; its nodeId is the JCS envelope hash.
  No `targetNodeId`, no `output`. The builder refuses, with an `Error` whose message starts
  `buildLayoutNode:`, a payload that does not meet the §8.14.1 table: a missing field, a wrong type at
  the top level or in a `disclosure` or `steps` sub-member, a `version` that is not an integer of at
  least 1, an empty `appliesTo` or `order`, a repeated `order` entry, or a member outside the table. Part
  names are not checked (§8.14.4). The values are emitted as supplied, copied, with the `disclosure` and
  `steps` sub-members in table order.
- **`layoutNodeId` on `attestation/publishes/v1` (spec §8.10.1).** `AttestationInput` and
  `AttestationNode` gain an optional `layoutNodeId`, emitted after `releasedAt` only when supplied and
  only for the publishes sub-type. A publication attestation built without it is byte-identical to one
  built by 0.8.0 (a test pins it against the published 0.8.0's output).

## 0.8.0 — 2026-09-27

The core-minors release (typedstandards#113, shipped in #115 and #116). **A minor bump** — four more
attestation sub-types are emittable, `EnvelopeInput` gains `vcsRef`, raw-bytes/v1 signs over a
BlobRef, and `CommitmentLifecycle.status` gains `superseded`. It depends on
`@typedstandards/verify-core` `^0.13.0`.

- **`CommitmentLifecycle.status` widens to `'superseded'` (typedstandards#113, G0 D2)**, with optional
  `supersededAt` and `successorNodeId`, matching verify-core's lifecycle statuses.
  `buildCommitmentView` carries the value verbatim, as before. This change alone does not widen
  `EmittableAttestationType`; the next entry does.
- **`buildAttestationNode` emits `attestation/supersedes/v1`, `revises/v1`, `corroborates/v1` and
  `contradicts/v1` (typedstandards#113, G0 D1-D4).** They join `EmittableAttestationType`, and their
  URI constants (`ATTESTATION_SUPERSEDES`, `ATTESTATION_REVISES`, `ATTESTATION_CORROBORATES`,
  `ATTESTATION_CONTRADICTS`) are re-exported from verify-core. The spec §8.12.1 payload fields are new
  optional inputs, each emitted only when supplied: `successorNodeId` (supersedes, revises), `scope`
  and `reasoning` (corroborates, contradicts). `scope` is a string; `reasoning` is a string or a JSON
  object (new type `AttestationReasoning`), emitted verbatim. Required fields are not enforced here.
  `attestation/endorses/v1` stays reserved.
- **`vcsRef` (G0 D7; hub ADR-0016 §B).** `EnvelopeInput` and `RecordPackage` gain an optional
  `vcsRef` (new type `VcsRef`: `repoUrl` and `commitSha`, `path` and `ref` optional). `buildEnvelope`
  emits it verbatim as a top-level field after `signer`, on v0.1 envelopes only, so the envelope hash
  and, under legacy-json/v1, the content hash cover it. An input with no `type` carrying `vcsRef`
  throws.
- **raw-bytes/v1 over a BlobRef (G0 D8; spec §8.2).** For a v0.1 input under raw-bytes/v1 whose
  `output` is a BlobRef, `buildEnvelope` sets `contentHash.sha256` to the hex part of `output.ref`;
  it threw before. A malformed reference, or an object `output` that is not a BlobRef, throws.
- Inputs that supply none of these build byte-identical packages and nodes: `reference-golden.json`
  and its suite are unchanged. New derived golden cases, hand-written from their spec rows, are in
  `src/__fixtures__/derived-golden.json`.

## 0.7.0 — 2026-09-24

The certificate-chain split in verify-core 0.12.0 (typedstandards#100). **A minor bump**, taken with
verify-core's; produce-core's own source does not change.

- **Dependency.** `@typedstandards/verify-core` `^0.12.0`. Under 0.x semver `^0.11.0` excludes 0.12.0,
  so the range moves with verify-core's release. A producer that also verifies gets 0.12.0's readings:
  a chain link signed with an algorithm the validator does not implement reads
  `chain_algorithm_unsupported`, and `chain_signature_invalid` means only a link whose signature does
  not verify. typedstandards.org's verifier now fails a timestamp with an invalid chain signature,
  where it was a caveat.
- No export, envelope or hash changes. The byte-golden suite passes unmodified.

## 0.6.0 — 2026-09-22

The verifier follow-ons (anchored at `typedstandards#98`). **A minor bump** — a new export.

- **`RAW_BYTES_CANONICALIZATION` is re-exported from verify-core (typedstandards#91)**, beside
  `LEGACY_JSON_CANONICALIZATION` and `DATHERE_AG_JUPYTER_CANONICALIZATION`, with verify-core's value.
  A producer using `raw-bytes/v1` no longer imports the rule URI from verify-core directly. The
  constant has been in verify-core since 0.10.0.
- **Dependency.** `@typedstandards/verify-core` `^0.11.0`. Under 0.x semver `^0.10.0` excludes 0.11.0,
  so the range moves with verify-core's release, and a producer that also verifies gets 0.11.0's
  checks.

## 0.5.0 — 2026-09-22

Specification v0.1.9 (hub ADR-0030, anchored at `typedstandards#77`): producing for a self-certifying
signer. **A minor bump** — a new export and one relaxed input rule; no envelope hash moves.

- **`deriveKeyDerivedIdentifierFromKey(key)`** returns the `did:key:z…` identifier for a caller-supplied
  Ed25519 key. It runs `derivePublicKeySpki` and then verify-core's `deriveKeyDerivedIdentifier`, so the
  producer and the verifier compute one value from one implementation. ADR-0030 §5 says the envelope
  `kid` and `metadata.signingKeyId` SHOULD be that string.
- **`buildCommitmentView` accepts an absent `trustRegistryUrl` in exactly one case:** the signer's
  identifier is key-derived and its `bindingTier` is `pseudonymous`.
  - In that case the builder derives the identifier from `signature.publicKey` and throws when it
    differs from `signer.identifier`, or when the key is missing or is not an Ed25519 SPKI.
  - The view omits the `trustRegistryUrl` key; it does not emit it as `null`.
  - Every other case keeps the ADR-0024 throw with its message unchanged.
  - `trustRegistryUrl` is optional in `CommitmentViewInput`.
- **Re-exported from verify-core 0.10.0:**
  - `CaptureMethod` gains `'script-run' | 'tool-emitted'`;
  - `PROFILE_CAPTURE_VOCAB` gains the `scripted-recomputation` entry;
  - `computeContentHashSha256` accepts the `raw-bytes/v1` rule.
- **Byte-golden suite.** It gains `v01-self-certified-signer`, captured from the reference packager at
  `civic-ai-tools-website` `d39fdc17`, with a caller-supplied pseudonymous `did:key` signer, and
  cross-checked by an independent RFC 8785 JCS computation. The existing cases pass unmodified.
- **Dependency.** `@typedstandards/verify-core` `^0.10.0`, which this version's new code requires.

## 0.4.0 — 2026-09-02

A recorded tool-call failure reaches the envelope. **A minor bump** — two new optional interface
members; nothing already published is affected and no envelope hash moves.

- **`EnvelopeQuery` gains `failed?: boolean` and `failureKind?: string`**, emitted after
  `resultColumns` in the envelope's fixed key order. A producer that records a rejected tool call
  can now state it inside the signed package: a failed call is not distinguishable from a
  successful zero-row one by `resultRows`, so a consumer that reads only the package had no way to
  recover it. `failureKind` is a producer-supplied short label — the reference producer emits
  `timeout`, `unavailable`, `not_configured`, `unknown` — and the core validates it no more than it
  validates `operationType`: no vocabulary, no derivation table, no fallback.
- **Byte-identical for every entry that omits them.** Both `JSON.stringify` and JCS omit an
  undefined-valued key, so an entry recording no failure serializes to the bytes it did before and
  every already-published envelope hash is unchanged. All eight byte-golden envelope fixtures pass
  unmodified. Unknown caller keys are still dropped by the literal re-emission.
- No change to hashing, canonicalization, signing, attestation, or the external-proof codecs.

## 0.3.0 — 2026-08-19

Vocabulary settlement (spec v0.1.5 Appendix J; registry Q50/Q66, ADR-0025,
anchored at `civic-ai-tools#160`). "Evidence" is retired from the artifact and
infrastructure brand role and retained only for the epistemic
Question/Evidence/Claim role. **A minor bump** — a new export plus one wire-key
change on newly built views; nothing already published is affected.

- **`RecordPackage` is the canonical envelope type.** `EvidencePackage` remains
  exported as a **deprecated type alias** of it — a pure alias, so the two names
  are interchangeable in every position and no consumer typed against the old
  name has to change. Removed no earlier than the next MAJOR version. Migration
  class `alias-and-deprecate` (Appendix J). A compile-time assertion in
  `envelope.ts` fails `tsc` if the two names ever stop being the same type.
- **`buildCommitmentView` emits `protocolVersion`** instead of
  `evidenceProtocolVersion` (spec §8.8.1). **Wire change on NEW emissions
  only.** The key is `frozen-in-signed-artifacts`: every already-published view
  keeps `evidenceProtocolVersion` forever — rewriting it would change the
  envelope hash and invalidate the signature — and conformant verifiers MUST
  accept both keys for both eras (Appendix J §J.4 rules 1–2), so a corpus mixing
  the two verifies uniformly. New emissions carry the new key **alone**, not
  both: emitting both would place a redundant second assertion inside every
  freshly signed artifact and give the prior-era key an indefinite life on the
  producing side. Value unchanged (`0.1.0`); field position in the view
  unchanged (still first); no other key moved. A consumer that reads the field
  by its literal old name from a view built by THIS version will not find it —
  the fix is to accept either key, which the spec already requires. Reaches
  production only when a publisher adopts this minor.
- Package `description` and one `keywords` entry now say "record packages"
  rather than "evidence packages"; the README gains a vocabulary section with
  the old→new table and imports `verifyRecord` in its walkthrough.
- New regression guard in `commitment.test.ts`: a built view must carry
  `protocolVersion` and must NOT carry `evidenceProtocolVersion`.
- No change to envelope assembly, hashing, canonicalization, signing, or the
  external-proof codecs. Every byte-golden fixture passes unchanged.

## 0.2.1 — 2026-08-12

- **`buildCommitmentView` no longer defaults `visibility`; an absent value is
  now an error.** **Behavior change:** a caller that omitted the field
  previously got `visibility: 'published'` in the returned view and now gets a
  thrown `Error`. This is a defect fix, not a removed feature: the commitment
  view is the artifact a third party resolves while verifying (spec §9.2.1),
  the spec marks `visibility` required and defines no default (§8.8.1), and
  the old default both asserted a disclosure state nobody supplied and failed
  *open* — a producer who meant `sealed` and omitted the field emitted a view
  telling every reader the content was publicly disclosed. Absent is now
  refused at the call, matching the `trustRegistryUrl` guard beside it; the
  field stays optional in the TypeScript type, so this is a runtime change
  only and a future minor makes it required in the type as well. The
  vocabulary of record is `sealed` / `public`; the pre-ADR-0016 spellings
  `committed` / `published` remain accepted inputs, carried verbatim — the
  core still normalizes nothing. `contentProfile`'s `'default'` is unaffected
  and deliberately kept: §8.8.1 defines that value for a package carrying no
  profile, so it states an honest not-applicable rather than a fact about the
  record. The rule is civic-ai-tools ADR-0024.
- Removed the `prepare` (install-time build) script (typedstandards#39).
  A fresh `npm ci` at the monorepo root previously failed here: npm runs
  workspace `prepare` scripts in location order, so this package's tsc ran
  before `@typedstandards/verify-core`'s dist existed — and npm 10.x runs
  workspace `prepare` even under `--ignore-scripts`. Builds are now explicit
  (`npm run build:verify-core`, then `npm run build`; CI does the same).
  Published tarballs are unchanged — `prepublishOnly` still builds at
  publish — but installing this package from git no longer auto-builds
  `dist`.

## 0.2.0 — 2026-08-01

- **Re-exports from `@typedstandards/verify-core`** so a producer-side
  consumer needs a single import and a single declared dependency:
  `sha256Hex`, `isBlobRef`, `DATHERE_AG_JUPYTER_CANONICALIZATION`,
  `PROFILE_CAPTURE_VOCAB` (the Q32 captureMethod vocabulary table), and the
  `CaptureMethod` type. Flagged in civic-ai-tools#116 P1: the S2 harness
  consumed these from verify-core transitively, undeclared. Joins the
  existing `LEGACY_JSON_CANONICALIZATION` / `computeEnvelopeHash` /
  `computeContentHashSha256` re-exports; no behavior change.
- **`ED25519_SPKI_PREFIX` de-duplicated** (typedstandards#36) — `signing.ts`
  now imports the constant verify-core 0.8.0 exports instead of declaring a
  byte-identical local copy; `@typedstandards/verify-core` dependency range
  bumped to `^0.8.0` accordingly. No behavior change.

## 0.1.0 — 2026-07-31

- **Declared `@noble/curves` as a direct dependency** (`^2.2.0`, aligned with
  verify-core's range) — `signing.ts` imports it directly, so it must not be
  a phantom dependency reached through verify-core; strict-layout consumers
  (pnpm, Yarn PnP) would otherwise fail to resolve it.

Initial release: the format-neutral, I/O-free producer core, extracted from
the reference application's producer path (Q59 resolved via option (a); the
format/domain line is recorded in civic-ai-tools ADR-0021).

- **Envelope assembly** (`buildEnvelope`) — spec §8.1/§8.2 `content/*`
  packages on both chains (legacy `JSON.stringify` and v0.1 RFC 8785 JCS),
  with the reference implementation's conditional-spread byte discipline and
  caller-supplied determinism inputs (`packageId`, `createdAt`,
  `signingKeyId`). Unsigned results are first-class (ADR-0020): a complete
  package + envelope hash, no signature, no status label.
- **Attestation assembly** (`buildAttestationNode`) — spec §8.12
  `attestation/*` envelopes (withdraws / reinstates / publishes / locatedAt /
  evaluates) with nodeId = JCS envelope hash.
- **Signing mechanism** (`signEnvelopeHash`, `derivePublicKeySpki`) —
  Ed25519ph over the UTF-8 envelope-hash hex string (§8.3.1), key and kid
  caller-supplied; key handling re-implemented off `node:crypto` (raw seed or
  PKCS8 DER via a strict ASN.1 read, `@noble/curves` public-key derivation).
- **Pure external-proof codecs** — RFC 3161 `TimeStampReq` DER builder, Rekor
  `hashedrekord` v0.0.1 proposal body + response parser. No `fetch` anywhere;
  submission stays caller-side.
- **Commitment view** (`buildCommitmentView`) — the §8.8.1 proof sidecar from
  caller-supplied fields; `trustRegistryUrl` is required configuration, never
  a constant.
- **Generic PROV-O helpers** — §8.9 graph/context/node/edge builders; domain
  namespaces and graph walking stay caller-side.
- **Proof harness** — a byte-golden fixture suite captured from the reference
  implementation (each fixture attributed to its source test; byte-identical
  serialized JSON, content hashes, envelope hashes for equivalent inputs); an
  offline produce→verify round-trip asserting §9.2 checks #1–#6 and #11–#15
  against `@typedstandards/verify-core`; codec round-trips against
  verify-core's RFC 3161 / Rekor parsers (including a real TSA token).
- **Discipline** — browser-safe, `sideEffects: false`, no Node built-ins, no
  environment reads, no clock, no RNG (ESLint rule + browser-safety and
  determinism guard tests). Runtime dependency: `@typedstandards/verify-core`
  only.
