# Changelog — @typedstandards/verify-core

Factual record of what changed per published version. Check numbers (#1–#17)
refer to the Typed Standards specification §9.2 verification sequence. Issue
references are to `npstorey/civic-ai-tools-website` (#119 is the offline-crypto
hardening arc; #116 is the standalone-verifier arc this package was extracted
in).

## 0.20.0 — 2026-12-29

**A minor bump**: there is a new export, and check #10 gives another status for some records.

- **Check #10, a package that names no signer (specification §8.10.1).** The new `lifecycleTargetOf(record, held)`
  gives the signer a record's lifecycle attestations are matched against, as a `LifecycleTarget`:
  `signerIdentifier`, and the record's `publicKey`. It is the package's `signer.identifier`; or, for a package that
  names none, the one identity that a registry fetched from its declared URL records for the record's key, in the
  entries that decide that key. A `did:key` identity is used only when the record's key derives it. When there is
  none, or the package is not at hand, `signerIdentifier` is `null`, and `publicKey` is given only when the record's
  signature verifies under it. A registry carried in a bundle gives no name. `verifyLifecycleChain` takes both
  values, and its arguments are unchanged.
- **`checkAttestationNode` accepts a target whose `signerIdentifier` is `null`** (§8.10.1): a publisher-only node
  that the target's `publicKey` signed reads `authorized`, and any other reads `other_signer`, whatever signer the
  node names, or none. With no `publicKey` either it reads `not_checked`. `target.publicKey` is optional.
- **Check #10, the view's `lifecycle` member (§8.10.4).** `verifyRecord` reads `input.lifecycle` beside
  `deps.lifecycleResolution` when the resolution holds no `withdraws`, `reinstates` or `supersedes` that names the
  record, one that does not verify included. When the member states a withdrawal, it gives the status with source
  `legacy-columns`, and what the resolution reports of the carried entries is kept. A resolution that states a
  status itself is returned as it is: one that is not `active`, that has a `withdrawnAt`, `reinstatedAt` or
  `supersededAt`, or whose source is `legacy-columns`. `verifyLifecycleChain` returns such a resolution only for a
  chain that holds one of the three attestations; a caller can build one without. Before, a resolution was
  returned as it was, whatever `input.lifecycle` said.

## 0.19.0 — 2026-12-29

**A minor bump**: `checkSignerIdentity` requires an argument that was optional, and there are new exports and one
new result field.

- **The table of specification §9.1.1 is exported** as `REJECTING_RESULTS`: for each check, which statuses
  reject the node and which are reported. `rejectingChecks(result)` lists the checks of a `verifyRecord`
  result that reject the node, in the order of their numbers, each with its field and status; the list is
  empty when none does. Results found while a file is read (the table's `before #1`) are not in a result, so
  the function does not list them.
- **`checkSignerIdentity` requires its fourth argument**, `publicKey: string | undefined`. No registry entry is
  found without the envelope's key, so a caller that has none now passes `undefined`. What it returns is
  unchanged.
- **A malformed trust registry has an error of its own.** A key lookup in a registry with no list of `keys`, or
  with an entry that is null or undefined, throws `MalformedRegistryError`, whose message names
  `validateRegistry`. `verifyRecord` and the other functions that look a key up throw the same error. An entry
  of another wrong shape lists no key.
- **Check #10: an entry with no attestation node is set aside and counted.** `verifyLifecycleChain` gives the
  count as `entriesWithoutNode` (absent when there is none); the other entries are read as before. A list that
  is not an array, and a call to `checkAttestationNode` with no node, throw `MalformedAttestationError`.
- **One rule for an envelope's `kid`.** Missing, `null` and `""` say that the envelope has none; any other value is
  its `kid`. One that is not a string is in no key document, so check #5 reads `unknown_key` when a document is
  held. Checks #5, #6, #10 and #14 and the result's `kid` read the same rule.
- `RFC3161_REASON_STATUS` gives the status (`failed` or `unconfirmed`) of each reason a timestamp does not
  verify, as `REKOR_REASON_STATUS` does for check #8.
- **New exports:** `REJECTING_RESULTS`, `rejectingChecks`, `RFC3161_REASON_STATUS`, `MalformedRegistryError`,
  `MalformedAttestationError`, and the types `ResultAnswer`, `RejectingCheck`, `RejectingResultsRow` and
  `TimestampCheckStatus`. None is removed.
- `@noble/curves` moves to `^2.5.2` (typedstandards#221).

## 0.18.0 — 2026-12-28

**A minor bump**: new exports and result fields, and checks #2, #4, #5, #7, #8, #10 and #14 give another
status for some records. Section numbers are the specification's. The library gives no overall answer; the
statuses named here as failing are the ones `@typedstandards/cli` 0.6.0 and typedstandards.org's verifier fail.

- **Check #2 (§8.3.1): one form for a signature.** `signature` and `publicKey` are RFC 4648 section 4 base64:
  the standard alphabet, `=` padding, no white space, 64 and 44 bytes. `algorithm` is `Ed25519ph` or
  `Ed25519`, spelled so; an absent label is read as `Ed25519ph`, any other value is `unsupported_algorithm`,
  and no other algorithm is tried. The new `signatureFailReason` says why a signature fails, on
  `VerifyResult`, `AttestationVerifyResult` and `AttestationCheck`.
- **A package or an attestation that holds a surrogate code point without its pair has no hash (§8.2)**, on
  either chain. `computeEnvelopeHash` and `jcs` throw `UnpairedSurrogateError`, which gives the place as a JSON
  Pointer, and so do the functions that compute that hash: `recomputePackageHash`, `verifyRecord`,
  `verifyLifecycleChain`, `verifyAttestationNode` and `checkAttestationNode`.
- **Check #4 (§8.2): any JSON object in `contentHash` puts the package on the RFC 8785 chain**, an empty one
  included. With no `sha256` member it reads `contentHash_no_supported_algorithm`; a `sha256` that is not a
  string is `content_hash_mismatch`. `isMultihashContentHash` and `ContentHashCheck.contentHash` type the
  members as `unknown`; they were `string`.
- **Check #5 (§8.3.3): how a key is looked up.** An entry lists the key when its `kid` is the same text and its
  `publicKey` decodes to the same bytes. Of several, the most restrictive decides: `revoked`, then the new
  verdict `unknown_status` (any status the specification does not define, an absent one included), then
  `deprecated` by the earliest date, then `active`. An envelope with no `kid` is looked up by its key.
- **Check #5: a signer whose identifier is derived from its key is looked up in the same way**, with a `kid` or
  without. From a document fetched from the package's declared address every status counts; from any other,
  only `revoked`, `deprecated_invalid` and `unknown_status` do. When the key is not listed, no document is held
  or the status does not count, a match at `pseudonymous` reads `self_certified`, and any other such signer
  reads `registry_unavailable`, or `legacy_embedded` for a pre-v0.1 package with no `kid`. `unknown_key` is not
  reported for such a signer.
- **Check #5: a `deprecated` key needs a proved time earlier than `deprecatedAt`.** A proved time is a verified
  RFC 3161 token's, or the transparency log's when the log's own signature over it verifies;
  `metadata.createdAt` is never one. `deprecatedAt` is an RFC 3339 date-time with a time of day and an offset;
  with any other value, or no proved time, the key reads `deprecated_invalid`.
- **The transparency log's time.** `VerifyInput` takes `rekorIntegratedTime`, `rekorSignedEntryTimestamp` and
  `rekorLogIndex` (the entry's position in the whole log). `rekorTime`, on every result, reads `absent`,
  `proved`, or `not_proved` with a reason. `rekorIntegratedTime` is returned only when it is proved.
- **Check #7 reads a `TimeStampToken` alone** as it reads the `TimeStampResp` around it.
- **Check #8 ends in one status**, in the new `rekorCheck` on every result: `absent`, `included`, `matched`,
  `failed` or `unconfirmed`, with a reason for the last two. A proof supplied in full that does not hold for
  the package is `failed`; an incomplete one, a checkpoint with no signature line of a pinned key, and a log
  that cannot be read are `unconfirmed`. `rekorInclusionProof` is JSON text or a JSON object.
- **Check #10 (§8.8.1, §8.10.1): a `reinstates` moves the status only when its `priorWithdrawalNodeId` is the
  latest withdrawal before it** that the record's signer made. The chain is ordered by `metadata.createdAt`,
  compared as a time, then by `nodeId`. A caller of `resolveLifecycleFromChain` passes the pointer on each
  `reinstates` view.
- **Check #10: a withdrawal by the record's signer whose `createdAt` is absent or is not an RFC 3339 date-time
  stands**, whatever else is in the chain. No reinstatement lifts it, one that names it included, and no
  supersession replaces it. A `reinstates` with such a `createdAt` lifts nothing, and is listed in
  `unmatchedReinstatements`.
- **Check #10: a record whose package is not at hand (§8.10.1).** `verifyLifecycleChain` takes `null` for the
  signer identifier. An attestation then counts when `targetPublicKey` signed it, whatever signer it names, and
  no other counts. Pass that key only when the record's own signature verifies under it.
- **Check #10: new fields.** `LifecycleResolution` gains `unmatchedReinstatements`, `failedAttestations` and
  `otherRecordAttestations`, each absent when empty. `verifyAttestationNode` reads an empty `signature` or
  `publicKey` as a signature that fails; `signatureValid` is `null` only when there is no envelope.
- **Check #14: `checkSignerIdentity` finds an entry only when it is given the public key**, by the lookup of
  check #5, so it also reads the entry of an envelope with no `kid`. A lifecycle attestation by a key-derived
  signer whose envelope has no `kid` is bound by derivation alone, and no document is read for it.
- **New exports:** `evaluateSignature`, `SIGNATURE_FAIL_REASONS`, `findUnpairedSurrogate`,
  `UnpairedSurrogateError`, `evaluateKeyTrust`, `decidingEntries`, `keyTrustAt`, `samePublicKey`,
  `provedTimeOf`, `readInclusionProof`, `REKOR_REASON_STATUS`, and their types. None is removed.

## 0.17.1 — 2026-12-23

**A patch**: no export, signature or type changes.

- **The time of a transparency-log entry bounds the signing time (check #5) only when the entry
  records this package's hash.** `verifyRecord` returns `rekorIntegratedTime` under the same rule.
  `rekorVerified` and `rekorDetails` do not change.
- **`engines.node` is `>=22`; it was `>=18`.** The dependency `canonicalize` `^5.1.0` has required
  Node 22 since 0.15.0, so the earlier statement was false (typedstandards#165, #110). The README's
  install section states the floor.
- `@noble/curves` moves to `^2.5.1` (typedstandards#206).

## 0.17.0 — 2026-12-21

The A4 release (anchor npstorey/civic-ai-tools#346). **A minor bump**: a new row in the subtype table,
through which check #16 reads `ok` for a record it did not. No export, signature or type changes.

- **The `ai-assisted-analysis/civicaitools-v2` row is registered (hub ADR-0041; spec §8.6).**
  `PRODUCER_PROFILE_SUBTYPES` holds three rows: `ai-assisted-analysis/datHere`,
  `ai-assisted-analysis/civicaitools-v1`, then `ai-assisted-analysis/civicaitools-v2`, which admits
  `datHere` and `default` and pins revision 1 of its guidance bundle (2026-12-20):
  `https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.20-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v2/bundle.json`,
  SHA-256 `3f4a3b7565c9724d10cb568676e3ae0ca4993b855716d5dce9b7d575230c493b`. Check #16 reads `ok`
  for a `civicaitools-v2` record under either content profile; under `datHere` it read
  `contentProfile_inconsistent`, because a subtype with no row admitted `default` only. The `datHere`
  and `civicaitools-v1` rows are unchanged. The local copy of the bundle (not published) is
  byte-identical to the hub file at tree `94d0dc4d`; its provenance is in `src/__fixtures__/README.md`.

## 0.16.1 — 2026-12-10

The CV-1 patch (anchor npstorey/civic-ai-tools-website#837). **A patch**: no export, signature or type
changes.

- **The `ai-assisted-analysis/civicaitools-v1` row pins revision 6 of its guidance bundle**
  (2026-12-08), as hub ADR-0038's amendment of 2026-12-08 records:
  `https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.19-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json`,
  SHA-256 `e1f6ddf5255f7cc9b172ac9077457df93624f37c2224b7a0a61d82fc0f128a19`. The row's key and
  `admits` are unchanged. The local copy (not published) is byte-identical to the hub file at
  tree `e70ca096`; its provenance is in `src/__fixtures__/README.md`.

## 0.16.0 — 2026-12-03

**A minor bump**: a new export, and a type URI check #12 newly reads `ok`.

- **`content/host/v1` is registered (hub ADR-0040; spec §8.15).** New export `CONTENT_HOST`
  (`'content/host/v1'`). `KNOWN_TYPE_URIS` holds nineteen entries: `content/analysis/v1`,
  `content/layout/v1`, then `content/host/v1`, then the sixteen attestation sub-types in the §8.12.1
  table order, unchanged. Check #12 reads `ok` for a host declaration, where it read `unknown_type`.
  No payload check is added: a host node's envelope verifies as any node's (§8.15.6, ADR-0040 §G).

## 0.15.4 — 2026-11-13

The S3-A patch (anchor npstorey/civic-ai-tools#318). **A patch**: no export, signature or type
changes.

- **The `ai-assisted-analysis/civicaitools-v1` row pins revision 5 of its guidance bundle**
  (2026-11-13), as hub ADR-0038's amendment of 2026-11-13 records:
  `https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.17-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json`,
  SHA-256 `9946c58f2a4e800388b10f31a43a099c5a1d97b4f5084dbbff8351480d9223d5`. The row's key and
  `admits` are unchanged. The local copy (not published) is byte-identical to the hub file at
  tree `37f1893d`; its provenance is in `src/__fixtures__/README.md`.

## 0.15.3 — 2026-11-13

The S2-C patch (anchor npstorey/civic-ai-tools#317). **A patch**: no export, signature or type
changes.

- **The `ai-assisted-analysis/civicaitools-v1` row pins revision 4 of its guidance bundle**
  (2026-11-12), as hub ADR-0038's amendment of 2026-11-12 records:
  `https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.16-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json`,
  SHA-256 `4c623892516dc1996e412c313c2208e0880d594e753ef0c9d2a1a3e4f4ce5c81`. The row's key and
  `admits` are unchanged. The local copy (not published) is byte-identical to the hub file at
  tree `ae4055e3`; its provenance is in `src/__fixtures__/README.md`.

## 0.15.2 — 2026-11-07

The S2-A patch (anchor npstorey/civic-ai-tools#309). **A patch**: no export, signature or type
changes.

- **The `ai-assisted-analysis/civicaitools-v1` row pins revision 3 of its guidance bundle**
  (2026-11-07), as hub ADR-0038's amendment of 2026-11-07 records:
  `https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.15-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json`,
  SHA-256 `db8175703601a5de9d785a2cda93db194eb05cdeeb222dcfd509ea8ab249f016`. The row's key and
  `admits` are unchanged. The local copy (not published) is byte-identical to the hub file at
  tree `d958f067`; its provenance is in `src/__fixtures__/README.md`.

## 0.15.1 — 2026-11-02

The R11 patch (npstorey/civic-ai-tools#293; anchor npstorey/civic-ai-tools#294). **A patch**: no
export, signature or type changes.

- **Check #8's inclusion verdict requires the log entry to record this record's hash.**
  `rekorInclusion.inclusionVerified` and `checkpointVerified` are true only when the entry body's
  `spec.data.hash` is `sha512` with the value `rekorHashForPackage(packageHash)`. That holds for an
  entry body and proof the input carries (`verifyRecord`) and for an entry `verifyRekorEntry`
  fetches (its `inclusion`). An entry that does not record the hash, or an empty `packageHash`,
  reads both false, with the proof's `treeSize` and `leafIndex` and no `reason`.
  `verifyRekorInclusion` is unchanged: it checks inclusion alone.
- **Every genuine pairing reads as before.** Over the package objects and the carried log
  inclusions in this repository's fixtures, and two host-served commitment views, `verifyRecord`
  gives output deep-equal to 0.15.0's, with the entry carried, fetched, or both.
- **The `ai-assisted-analysis/civicaitools-v1` row pins revision 2 of its guidance bundle**
  (2026-11-02), as hub ADR-0038's amendment of 2026-11-02 records:
  `https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.14-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json`,
  SHA-256 `45bf3ab479325a791829ed9987f5f291fea44238b54bfb598f32f306f574eb9b`. The row's key and
  `admits` are unchanged. The local copy (not published) is byte-identical to the hub file at
  tree `bcd06c5f`; its provenance is in `src/__fixtures__/README.md`.

## 0.15.0 — 2026-10-30

The R10 release (civic-ai-tools#289; hub ADR-0038 §3, §5 and §6, specification v0.1.13 §8.1.1,
§8.6 and §9.2). **A minor bump**: new exports, a new `VerifyResult` field, and one combination
check #16 newly reads `ok`.

- **The subtype table (new exports `PRODUCER_PROFILE_SUBTYPES`, `isContentProfileConsistent`, and
  the types `ProducerProfileSubtypeRow` and `ProducerProfileBundleRef`).** Beside the profile-type
  table, one frozen row per built subtype of `ai-assisted-analysis`, keyed by the full
  `producerProfile` value:
  - `ai-assisted-analysis/datHere` admits `datHere`, with no bundle pinned;
  - `ai-assisted-analysis/civicaitools-v1` admits `datHere` and `default`, with its guidance
    bundle pinned by URL
    (`https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.13-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json`)
    and SHA-256 (`724e399e02db8993041b64982eec731505084bec2ec5e6ca58fda2de8087a281`), revision 1.

  `isContentProfileConsistent(producerProfile, contentProfile)` is the §8.1.1 invariant over the
  table: the content profile is one the subtype's row admits; a subtype with no row admits
  `"datHere"` exactly when it begins with `ai-assisted-analysis/datHere`, and `"default"` exactly
  when it does not. Only the table's own keys are rows. The row does not change the capture
  vocabulary: `PROFILE_CAPTURE_VOCAB`, `resolveProfileType` and `captureVocabForProfile` (check #15)
  are unchanged.
- **Check #16 reads the predicate.** `checkContentProfile` reports `contentProfile_inconsistent`
  when `isContentProfileConsistent` is false, in place of the `startsWith` comparison. The no-row
  clause is that comparison, so every status is unchanged except one: `datHere` under
  `ai-assisted-analysis/civicaitools-v1` reads `ok` (it read `contentProfile_inconsistent`). No
  published record carries that combination.
- **Check #3's implicit rule reads the predicate.** For a package with no
  `contentCanonicalization`, a `producerProfile` reads as datHere when its subtype admits
  `"datHere"` and not `"default"`, which is the `startsWith` reading for the `datHere` row and every
  subtype with no row; under `ai-assisted-analysis/civicaitools-v1` the choice is
  `metadata.contentProfile`'s. Every result is unchanged.
- **Check #17, the content-profile system prompt (new exports `checkSystemPrompt`,
  `SYSTEM_PROMPT_STATUSES`, and the types `SystemPromptStatus` and `SystemPromptCheck`).** When
  `metadata.contentProfile` is `"datHere"`, `skillMetadata.skillText` as a non-empty string reads
  `ok` (`form: 'string'`) and as a BlobRef `ok` (`form: 'blobRef'`); absent, empty, or neither
  reads `skillText_absent`. Any other content profile (absent, `"default"` or unknown) reads
  `not_applicable`. `skillText_absent` is an attention status and never a failure. The check does
  not resolve a BlobRef (check #9 does).
- **`VerifyResult` gains `systemPrompt`** (`SystemPromptCheck | null`, null when the package is
  absent), set by `verifyRecord` beside `contentProfile`. Every other field of the result is
  unchanged. A consumer that builds a `VerifyResult` literal needs the new field.
- **Every earlier fixture reads as before.** Over the signed bundles, signed documents and package
  objects in this repository's fixtures and the hub harness's `reference-golden.json` and
  `in-loop-golden.json`, `verifyRecord`, `checkContentProfile`, `resolveContentCanonicalization`
  and `captureVocabForProfile` give byte-identical output to 0.14.0 once `systemPrompt` is removed.
  Check #17 reads `skillText_absent` on the five fixture packages that declare `datHere` without
  `skillText` (the hub reference golden's `v01-dathere-empty-notebook` and
  `v01-dathere-executed-notebook`, their copies in produce-core's `reference-golden.json`, and the
  hub's `in-loop-golden.json`), `ok` on the site's `q15-d67b8e` record, and `not_applicable` on
  every other.
- **Every lookup of a verify-core table by a value a record or bundle supplies reads only the
  table's own entries;** a malformed value reads as an unknown one. Every well-formed value reads as
  before.
- **A local copy of the bundle**, `src/__fixtures__/civicaitools-v1-guidance-bundle.json` (not
  published), byte-identical to the hub file at tree `7060f5e3`. A test asserts its SHA-256,
  `subtype`, `url` and admitted set against the row, without the network. Its provenance is in
  `src/__fixtures__/README.md`.

## 0.14.0 — 2026-10-16

The W5 release (civic-ai-tools#260, shipped in #146 and #147). **A minor bump**: new exports
(`CONTENT_LAYOUT`; `parseStrictJson` and `RepeatedMemberNameError`), and a type URI check #12 newly
reads `ok`.

- **`content/layout/v1` is registered (hub ADR-0034; spec §8.14).** New export `CONTENT_LAYOUT`
  (`'content/layout/v1'`). `KNOWN_TYPE_URIS` holds eighteen entries: `content/analysis/v1`, then
  `content/layout/v1`, then the sixteen attestation sub-types in the §8.12.1 table order, unchanged.
  Check #12 reads `ok` for a layout node, where it read `unknown_type`. No payload check is added: a
  layout node's envelope verifies as any node's (§8.14.5).
- **`parseStrictJson` and `RepeatedMemberNameError` (new exports; typedstandards#145,
  specification §8.2 and §9.2 check #1).** `parseStrictJson(text: string | Uint8Array)`
  refuses a JSON text that repeats a member name within an object, which is not I-JSON
  (RFC 7493), the input RFC 8785 JCS requires. It throws `RepeatedMemberNameError`
  (`name` `'RepeatedMemberNameError'`), carrying `memberName` (unescaped) and
  `pointer`, the JSON Pointer (RFC 6901) of the object that holds it. Names compare
  after unescaping; the same name in two different objects is not a repeat. A text with
  no repeated name returns exactly what `JSON.parse` returns, and a text that is not
  JSON throws what `JSON.parse` throws, unchanged. Bytes are decoded as UTF-8 with
  `fatal`. The walk keeps its own stack, so nesting the platform parser accepts does
  not overflow it. No dependency is added.
- **`verifyRecord` is unchanged:** it takes a parsed package, so the refusal belongs to
  whoever reads the text. `JSON.parse` keeps the last occurrence of a repeated name, and
  the envelope hash is computed over the parsed object, so a caller that parses a
  package with it accepts a text the specification refuses.
- **A negative vector**, `src/__fixtures__/repeated-member-name.bundle.json` (not
  published): the site's minted interop bundle with a second, earlier `summary` member in
  its package, which under `JSON.parse` gives the signed package's envelope and content
  hashes. Its provenance is in `src/__fixtures__/README.md`.

## 0.13.0 — 2026-09-27

The core-minors release (typedstandards#113, shipped in #114, #115 and #118). **A minor bump** —
`LIFECYCLE_STATUSES` gains `superseded`, so a consumer with an exhaustive `switch` or `Record` over
`LifecycleStatus` needs the new case, and `verifyLifecycleChain` now moves status only on a node
whose key is bound to the signer it names and that carries its required fields.

- **A lifecycle attestation moves status only when its signing key is bound to the signer it names
  (typedstandards#113).** `verifyLifecycleChain` takes an optional fourth argument, a
  `LifecycleKeyBinding` (`targetPublicKey`, `registry`, `registryProvenance`), and a carried node
  signer-matches only when its `signer.identifier` equals the target's and its key is bound:
  - a key-derived identifier (`did:key:`) binds by derivation from the node's own public key, the rule
    check #14 applies to a record;
  - any other identifier binds when the node is signed by the target record's own key
    (`targetPublicKey`), or when a registry fetched from its declared URL (`registryProvenance:
    'declared-url'`) lists the node's `(kid, publicKey)` under that identifier, read by the rules of
    checks #5 and #14. A registry carried in a bundle, or one with no stated provenance, never binds.

  A node that is not bound stays in `chain` and does not move status. A caller that passes no binding
  material gets a status moved only by `did:key` signers. `LifecycleAttestationView` gains an optional
  `keyBound`, set by `verifyLifecycleChain`, and `CarriedLifecycleNode.signature` gains an optional
  `kid`. `resolveLifecycleFromChain` is unchanged.
- **A carried lifecycle node that lacks a required payload field moves no status (typedstandards#113,
  spec §8.12.3).** In `verifyLifecycleChain`, a node that lacks a field `ATTESTATION_REQUIRED_FIELDS`
  lists for its sub-type (absent, null or the empty string: a `withdraws` with no `reason`, a
  `reinstates` with no `priorWithdrawalNodeId`, a `supersedes` or `revises` with no
  `successorNodeId`) stays in `chain` with `signerMatchesTarget` false, whoever signed it, and does not
  move the status. `LifecycleAttestationView` gains an optional `missingFields`, set by
  `verifyLifecycleChain` on every view: the fields the node lacks, by name, empty when it lacks none.
  `resolveLifecycleFromChain` and `checkAttestationNode` are unchanged.
- **On typedstandards.org** (the site's verifier; not part of this package's API): the carried lifecycle
  chain is resolved with the record's own signing key, and with the trust registry only when it was
  fetched from the record's declared URL. A carried lifecycle event that names the record's signer and
  lacks a required payload field adds one #10 line at `attention`, whose detail names the field, and
  the #10 row lists the event under the fields it lacks. A third party's event that lacks one reads as
  any third-party event does and adds no line (the owner's correction at the P5-fix gate, per G0 D6 as
  corrected).
- **`superseded` is a lifecycle status (typedstandards#113, G0 D2).** `LIFECYCLE_STATUSES` is
  `active`, `withdrawn`, `superseded`. `resolveLifecycleFromChain` reads the status from the latest
  signer-matched node among `withdraws`, `reinstates` and `supersedes`: a `supersedes` reads
  `superseded`; a `reinstates` reads `superseded` when a signer-matched `supersedes` precedes it and
  `active` otherwise; a later `withdraws` reads `withdrawn`. `revises` is surfaced in `chain` and never
  moves the status. `LifecycleResolution` gains `supersededAt` and `successorNodeId`, from the latest
  counting `supersedes`. For a chain of `withdraws` and `reinstates` only, the output is unchanged.
  `resolveLifecycleFromLegacyColumns` never derives `superseded`.
  - `LifecycleAttestationView` gains optional `successorNodeId` and `namesTarget` (set by
    `verifyLifecycleChain`: the node's `signer.identifier` equals the target's, bound or not).
  - `CommitmentLifecycleState.status` widens to `'superseded'`, with optional `supersededAt` and
    `successorNodeId`. `verifyRecord`'s STATE path still reads only the withdrawal columns.
  - New constants `ATTESTATION_SUPERSEDES`, `ATTESTATION_REVISES`, `ATTESTATION_CORROBORATES`,
    `ATTESTATION_CONTRADICTS`, and the lists `LIFECYCLE_STATUS_ATTESTATION_TYPES` (withdraws,
    reinstates, supersedes) and `LIFECYCLE_CHAIN_ATTESTATION_TYPES` (those and revises).
    `LifecycleAttestationType` and `LIFECYCLE_ATTESTATION_TYPES` stay `withdraws` and `reinstates`,
    the withdrawal/reinstatement pair. produce-core also emits `supersedes` and `revises`, so they are
    not the set it emits, and no verify-core check reads them.
- **A per-node authorization check, `checkAttestationNode` (typedstandards#113, G0 D6 and D4).** For
  `withdraws`, `reinstates`, `supersedes`, `revises`, `corroborates` and `contradicts`, in order:
  integrity and signature; the key binding, by `verifyLifecycleChain`'s rule; then the sub-type's
  authorization rule (spec §8.12.3). Publisher-only (the four lifecycle sub-types) runs when the
  attested record's signer and signing key are supplied, and otherwise reads `not_checked`; a node
  naming another signer reads `other_signer`, and one naming the record's signer under a key not bound
  to it reads `publisher_key_unbound`. Any-with-binding (`corroborates`, `contradicts`) needs the key
  bound to the node's own identifier (a `did:key` by derivation; any other identifier only by a
  registry fetched from its declared URL) and a `signer.bindingTier` in `BINDING_TIERS`
  (`pseudonymous`, `oauth`, `orcid`, `did-web`, `notarized`, `platform`). The result names each
  required §8.12.1 payload field the node lacks, in `missingFields`; it moves no status. New exports:
  `checkAttestationNode`, `ATTESTATION_AUTHORIZATION_RULES`, `ATTESTATION_REQUIRED_FIELDS`,
  `ATTESTATION_AUTHORIZATION_STATUSES`, `BINDING_TIERS`, and the types
  `AttestationAuthorizationRule`, `AttestationAuthorizationStatus`, `AttestationCheckContext`,
  `AttestationCheck`.
- **On typedstandards.org:** `superseded` reads `normal` ("Superseded by the publisher") and the #10
  row names the successor. A carried lifecycle event that names the record's signer, under a key not
  bound to it, adds one #10 line at `attention`; a third party's event adds nothing.

## 0.12.0 — 2026-09-24

The certificate-chain split (typedstandards#100, shipped in #106). **A minor bump** — `ChainFailReason`
and `Rfc3161FailReason` each gain a member, so a consumer with an exhaustive `switch` or `Record` over
either needs the new case.

- **A chain link signed with an algorithm the validator does not implement is no longer reported as an
  invalid signature.** `verifyCertChainToAnchor` checks each link's signature algorithm at the step
  where it verifies the link's signature:
  - an algorithm it does not implement (anything but RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or
    SHA-512; an ECDSA-signed intermediate, say) reads the new reason `link_algorithm_unsupported`. It
    used to read `link_signature_invalid`;
  - an RSA link whose signature does not verify keeps `link_signature_invalid`;
  - no other reason changes order, and `verifyCertSignatureRsa` is unchanged.
- **`verifyRfc3161Timestamp` reports that link as `chain_algorithm_unsupported`**, a new reason, where
  it used to report `chain_signature_invalid`. `RFC3161_FAIL_REASONS` holds fourteen codes.
  `chain_signature_invalid` now means only a link whose signature does not verify: a fault in the
  token, not a limit of the verifier. `verified` is unchanged, and no request is added.
- **On typedstandards.org** (the site's verifier, live since #106; not part of this package's API):
  - **a timestamp whose chain has a link with an invalid signature (`chain_signature_invalid`) now
    fails the package, where it was a caveat.** `chain_algorithm_unsupported` is a caveat, as the
    verifier's other policy limits are, and the #7 row reads amber for every caveat-class reason
    (typedstandards#104);
  - **bundle mode requests nothing.** A fully offline run gives `verifyRecord` a fetcher that sends no
    request, so a file the package references is not fetched and reads "not checked offline", and no
    transparency-log lookup is sent (typedstandards#105). A consumer that wants the same passes such a
    fetcher as `VerifyDeps.fetch`.

## 0.11.0 — 2026-09-22

The verifier follow-ons (anchored at `typedstandards#98`): specification check #6, the ratified
`attestation/revises/v1` (specification v0.1.10), one fetch per referenced file, and a timestamp result
that tells a token that does not verify from one whose only fault is its chain. **A minor bump** — new
exports, `VerifyResult` gains a field, and `Rfc3161FailReason` gains a member, so a consumer that
builds a `VerifyResult` literal (a test double, say), or has an exhaustive `switch` or `Record` over
the reasons, needs the new cases.

- **Check #6, `metadata.signingKeyId` consistency (`checkSigningKeyIdConsistency`,
  `SIGNING_KEY_ID_CONSISTENCY_STATUSES`; typedstandards#88).** Specification §9.2 check #6 was
  implemented nowhere. It compares the signature envelope's `kid` with the package's
  `metadata.signingKeyId` and reports one of:
  - `ok` — both present and equal;
  - `signingKeyId_mismatch` — both present and different; the one failing status (§8.3.1: the field
    MUST equal the envelope `kid`). The result carries `kid` and `signingKeyId`;
  - `kid_absent` — the envelope carries no `kid`; legitimate under a key-derived identifier, and on
    legacy packages, which carry neither field;
  - `signingKeyId_absent` — a `kid` that the signed bytes do not name, so the check cannot confirm
    it.

  `signer.identifier` is not compared: under a key-derived identifier the `kid` SHOULD be the
  identifier, which is not a condition of this check. `VerifyResult` gains `signingKeyIdConsistency`,
  null when there is no package, no signature envelope, or a malformed one. The captured and
  published packages measured for this change (the three captured commitment bundles, the
  self-certified interop fixture, the two ADR-0028 eval-run packages, and two published example
  bundles under a key-derived identifier) read `ok`, except the legacy capture, which carries neither
  field and reads `kid_absent`.
- **Check #12 registers `attestation/revises/v1` (typedstandards#96).** The ratified set is sixteen
  attestation sub-types plus `content/analysis/v1`; a node of that type read `unknown_type` and now
  reads `ok`.
- **One fetch per BlobRef URL per `verifyRecord` (typedstandards#90).** Under `raw-bytes/v1` with a
  BlobRef `output`, checks #9 and #4 each fetched the file. They now share one request per URL within a
  `verifyRecord` call, and report exactly what they reported before, including when the fetch fails and
  when the bytes do not match. No public signature changes, and no request is added.
- **Check #7 evaluates the TSA signature when the chain does not reach a pinned root
  (typedstandards#94).** `verifyRfc3161Timestamp` used to return at the chain step, so for a token
  whose chain did not reach a pinned anchor `signatureValid` read `null` whether the signature was
  genuine or not. It now reads `true` or `false` there as well. For a consumer:
  - `signatureValid` is `null` when an earlier step returned first (`parse_error`,
    `unexpected_algorithm`, `imprint_mismatch`, `no_message_digest`, `content_not_bound`,
    `no_signing_cert`, `eku_not_timestamping`), or when the signing cert's key is not a P-384 key.
    `true` means the signature verifies under the embedded signing cert's key; that key is trusted
    only when `chainVerified` is `true`. `false` means a P-384 key under which the signature does
    not verify, including a malformed signature encoding;
  - `reason` reports the token's own faults ahead of the chain's: `genTime_outside_validity`, then
    `unexpected_algorithm` for a signing-cert key that is not P-384, then `signature_invalid`, then
    the chain reason. A token with an unpinned chain and a signature that does not verify used to
    read `untrusted_root` (or another chain reason) and now reads `signature_invalid`. A signing-cert
    key that is not P-384 used to read the chain reason, or `signature_invalid` under a pinned chain,
    and now reads `unexpected_algorithm`. `untrusted_root`, `chain_incomplete`,
    `chain_signature_invalid` and `chain_outside_validity` are now reported only for a token whose
    TSA signature verifies and whose `genTime` is within the signing cert's validity;
  - **new reason `chain_outside_validity`:** an intermediate or root certificate not valid at
    `genTime`, a chain fault. `genTime_outside_validity` now means only the signing cert. A token
    whose signing cert is valid at `genTime` and whose intermediate or root is not used to read
    `genTime_outside_validity` and now reads `chain_outside_validity`;
  - **the message imprint is compared before the SignerInfo algorithms:** a token that does not bind
    this package's hash reads `imprint_mismatch` whatever algorithms it uses. One that did so with a
    digest or signature algorithm outside the checked set used to read `unexpected_algorithm`, and
    `imprintMatches` was `null` for any `unexpected_algorithm` result from that check; it is now
    `true` there;
  - each reason now names one kind of fault, so a consumer can classify a token by `reason` alone;
  - `verified` is unchanged: `true` only for a fully verified token chained to a pinned anchor. No
    request is added.
- **`KNOWN_TYPE_URIS` is exported.** The type URIs check #12 resolves `ok` (`content/analysis/v1` and
  the sixteen attestation sub-types), frozen, so a check outside this package can compare them with the
  specification's list.
- **`RFC3161_FAIL_REASONS` is exported.** The thirteen reasons `verifyRfc3161Timestamp` can return,
  as a frozen array; `Rfc3161FailReason` is now derived from it. It gains one member,
  `chain_outside_validity`, so a consumer with an exhaustive `switch` or `Record` over it needs the
  new case.

## 0.10.0 — 2026-09-22

Specification v0.1.9 (hub ADR-0029 and ADR-0030, anchored at `typedstandards#77`): a Producer Profile
for deterministic tool output, a raw-bytes content rule, a content-profile check, and a self-certifying
signer. **A minor bump** — new exports, and every type-level union below gains members, so a consumer
with an exhaustive `switch` or `Record` over one of them needs the new cases.

- **The `scripted-recomputation` Producer Profile (ADR-0029).** `PROFILE_CAPTURE_VOCAB` gains
  `scripted-recomputation: ['script-run', 'tool-emitted']`, a second stand-in entry under hub Q32, and
  `CaptureMethod` gains both values. Check #15 now resolves a `scripted-recomputation/<subtype>`
  package's capture method instead of reporting `producerProfile_bundle_unresolved`. The two signed
  ADR-0028 eval-run packages read `ok`.
- **`raw-bytes/v1` (`RAW_BYTES_CANONICALIZATION`).** A third content-canonicalization rule, in
  `KNOWN_CANONICALIZATION_RULES`: `contentHash` fingerprints the exact bytes of `output`.
  - With inline `output`, check #4 hashes its UTF-8 bytes.
  - With a BlobRef `output`, check #4 hashes the file's bytes obtained through the injected fetcher
    (`verifyContentHashWithFetch`; `verifyRecord` runs it):
    - `content_hash_mismatch` when they differ, or when `contentHash.sha256` differs from the hex of
      `output.ref`;
    - the new status `content_bytes_unavailable` when the bytes cannot be obtained. It is never `ok`
      without hashing.
  - `verifyContentHash` stays synchronous and I/O-free, with an optional `outputBytes` argument.
- **Check #16, the content-profile label (`checkContentProfile`, `CONTENT_PROFILE_STATUSES`,
  `KNOWN_CONTENT_PROFILES`).** Reads `metadata.contentProfile` and reports one of:
  - `ok`;
  - `contentProfile_absent` (read as `"default"`);
  - `contentProfile_unknown`;
  - `contentProfile_inconsistent` (compared with `producerProfile` only when both are present).

  `VerifyResult` gains `contentProfile`.
- **The self-certifying signer (ADR-0030).**
  - **The identifier.** `deriveKeyDerivedIdentifier` derives `did:key:z…` from an Ed25519 SPKI
    `publicKey`. `isKeyDerivedIdentifier` and `KEY_DERIVED_IDENTIFIER_PREFIX` recognize one.
  - **Key trust.** `KEY_TRUST_STATUSES` gains `self_certified` (`verified: false`) for a
    `pseudonymous` signer whose identifier matches its signing key.
  - **Check #14.** It gains `key_derived_match` and `key_derived_mismatch` (fatal; the result carries
    `claimed` and `derived`), and never reports `ok` under a key-derived identifier.
    `checkSignerIdentity` takes an optional `publicKey`.
  - **Registry provenance.** `VerifyDeps.registryProvenance` (`TRUST_REGISTRY_PROVENANCES`:
    `'declared-url' | 'bundle'`; absent is treated as `'bundle'`) states where the caller's registry
    came from.
    - For a key-derived identifier, only a `'declared-url'` registry can raise the status.
    - A bundle-carried registry contributes only `revoked` and `deprecated_invalid`.
    - This holds at every tier, and under a mismatch too.
  - **Base-58.** The encoder is written in place; there is no new runtime dependency.
- **Signers whose identifier is not key-derived are unchanged.** Already-signed packages verify
  exactly as before, apart from checks #15 and #16, which now resolve a `scripted-recomputation`
  profile and report a content profile.

## 0.9.0 — 2026-08-19

Vocabulary settlement (spec v0.1.5 Appendix J; registry Q50/Q66, ADR-0025,
anchored at `civic-ai-tools#160`). "Evidence" is retired from the artifact and
infrastructure brand role and retained only for the epistemic
Question/Evidence/Claim role. **A minor bump** — a new export, no removals, no
behavior change.

- **`verifyRecord` is the canonical §9.2 entry point.** `verifyEvidence` remains
  exported as a **deprecated alias**, and it is the same function object
  (`verifyEvidence === verifyRecord`), not a wrapper — every existing caller
  keeps working unchanged and gets byte-identical results. The alias is removed
  no earlier than the next MAJOR version. Migration class `alias-and-deprecate`
  (Appendix J).
- Package `description` and one `keywords` entry now say "record packages"
  rather than "evidence packages"; the README's usage example imports
  `verifyRecord` and states the alias explicitly. Present-tense references to
  the entry point in published JSDoc (`VerifyInput`, `lifecycle.ts`) name
  `verifyRecord`; past-tense historical narration of what the function did at
  earlier versions is left as written, since it remains accurate.
- New regression guard in `package-exports.test.ts`: both names must resolve
  and must be the same function object, so the alias cannot silently become a
  second implementation or disappear.
- No wire, algorithm, check-depth, or result-shape change. Already-signed
  packages are byte-identical and verify exactly as before.

## 0.8.1 — 2026-08-17

- Removed the `prepare` (install-time build) script (typedstandards#39).
  A fresh `npm ci` at the monorepo root previously failed in workspace
  `prepare` ordering (produce-core's tsc ran before this package's dist
  existed), and npm 10.x runs workspace `prepare` even under
  `--ignore-scripts`. Builds are now explicit (`npm run build:verify-core`,
  then `npm run build`; CI does the same). Published tarballs are unchanged —
  `prepublishOnly` still builds at publish — but installing this package from
  git no longer auto-builds `dist`.
- Docs only, no behavior change: removed reference-deployment framing from
  published JSDoc/README (typedstandards#44 P3, findings B10/B11). Four
  sites — `verifyBlobRef`'s JSDoc, the exported `FetchLike` type's JSDoc, the
  README's Fetch note, and `trust-registry.ts` — no longer treat
  civicaitools.org as the rule's rationale or "the platform" as the sole
  publisher. The plain-GET/no-custom-headers requirement now derives from
  CORS behavior itself (a custom header triggers a preflight, rejectable at
  a redirecting host), with the reference redirect kept as a named example;
  `trust-registry.ts`'s header states its actual contract (pure, registry
  passed in, loading is the caller's job) instead of pointing at an unshipped
  server file; each publisher is understood to have its own registry, named
  by `trustRegistryUrl`. No exported type, signature, or runtime behavior
  changed — most consumer-visible via `FetchLike`'s JSDoc in the published
  `.d.ts`.
- Docs correction, no behavior change: scopes the plain-GET/CORS claim above
  by execution environment (typedstandards#44 P4). The unscoped version was
  disproved during a live browser session: a cross-origin redirect response
  must itself carry CORS headers, or a browser's fetch fails regardless of
  how simple the triggering request was — a plain GET only avoids the
  *preflight* rejection, it does not make a redirect chain transparent in a
  browser. The claim had been verified only from Node/curl, where that
  constraint does not exist, then stated unconditionally. Now scoped: a
  plain GET avoids the preflight failure mode (kept, unchanged); a browser
  additionally needs the redirect response itself to carry CORS headers
  (the missing half, now stated); server-side/Node fetches follow redirects
  without that constraint (why the unscoped claim read true when written).
  Same three verify-core sites P3 touched for this class — `verifyBlobRef`'s
  JSDoc (`blob-ref.ts`), the exported `FetchLike` type's JSDoc (`types.ts`),
  and the README's Fetch note — plus the equivalent explanation and its
  cross-reference in typedstandards.org's client-side verify flow
  (`apps/web`, outside this published package). No exported type, signature,
  or runtime behavior changed — consumer-visible via `FetchLike`'s JSDoc in
  the published `.d.ts` and the README.

## 0.8.0 — 2026-08-01

- New export: `ED25519_SPKI_PREFIX` (`signature.ts`) — the fixed 12-byte
  Ed25519 SPKI DER prefix this module asserts in `extractRawPublicKey`.
  Previously duplicated locally by `@typedstandards/produce-core`'s
  `derivePublicKeySpki`, which now imports it (typedstandards#36). No behavior
  change; the bytes are identical.

## 0.7.0 — 2026-06-16

- #1 envelope integrity is now TRI-STATE. `VerifyResult` gains an
  `envelopeIntegrity: { status: 'verified' | 'altered' | 'unavailable'; reason? }`
  field. A null `package` (content not fetched) previously surfaced only as
  `hashMatch: false`, which a consumer could not distinguish from real tampering;
  it now resolves to `status: 'unavailable'`, distinct from the `altered`
  (bytes-present, hash-mismatch) case. `VerifyInput` gains an optional
  `contentUnavailableReason: 'private' | 'unfetchable'` so the caller can say WHY
  the content is absent — `private` (the commitment redacted the location for a
  sealed/committed record, integrity N/A) vs. `unfetchable` (a present location
  whose bytes could not be retrieved). Fixes the verifier false-alarming
  "Contents changed since signing" on a perfectly valid content-private package
  (npstorey/typedstandards#21). Additive and back-compatible: `hashMatch` is
  unchanged (still `false` in both the `altered` and `unavailable` cases), so
  existing consumers reading only `hashMatch` are unaffected.

## 0.6.1 — 2026-06-10

- Documentation only; no code changes. Corrects the README's stale "Check
  depth (v1)" section — checks #7/#8/#10 have run at full cryptographic depth
  since 0.2.0–0.6.0, not presence/hash-parity/state depth as previously
  described. Adds this changelog.

## 0.6.0 — 2026-06-07

- #7 hardening: strict RFC 5280 certificate-chain validation (#119 P4).
- Shared `parseInclusionProof` guard for #8 consumers (#119 P4).

## 0.5.0 — 2026-06-07

- #10 at full depth: independent verification of the signed lifecycle
  attestation chain, including reachability from the package node, replacing
  host-reported state (#119 P3).

## 0.4.0 — 2026-06-07

- #7 deepened: TSA certificate-chain verification to a pinned FreeTSA root;
  token `genTime` surfaced to check #5 (#119 P2b).

## 0.3.1 — 2026-06-07

- Fix: accept high-S ECDSA signatures (`lowS: false`) from third-party
  signers.

## 0.3.0 — 2026-06-07

- #7 at cryptographic depth: RFC 3161 token parsing, message-imprint match,
  and TSA signature verification, FreeTSA profile (#119 P2a).

## 0.2.0 — 2026-06-06

- #8 at cryptographic depth: Rekor Merkle inclusion-proof verification from
  the carried proof, against Rekor's pinned public key; carried-offline
  integration test (#119 P1).

## 0.1.0 — 2026-06-05

- Initial release (#116 WS2/WS3): the spec §9.2 check suite, browser-safe (no
  Node built-ins). #7 at presence depth, #8 at hash-parity depth, #10 at state
  depth; all other checks fully client-side.
