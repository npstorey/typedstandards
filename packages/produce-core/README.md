# @typedstandards/produce-core

The portable, **I/O-free** producer core for [Typed Standards][ts] record
packages — envelope, attestation, layout and host assembly (spec §8.1, §8.12,
§8.14, §8.15), the Ed25519ph signing mechanism (§8.3.1), pure external-proof codecs
(RFC 3161 `TimeStampReq`, Rekor `hashedrekord`), the §8.8.1 commitment view, and generic
PROV-O helpers. Its verification counterpart is
[`@typedstandards/verify-core`][vc] — a load-bearing runtime dependency
(joined only by `@noble/curves`, the curve suite both packages use): producer
and verifier share a single canonicalization/hash implementation, so both
sides compute one envelope hash by construction.

> Extracted from the reference application's producer path (Q59, resolved via
> option (a)): an independent implementation can emit packages that verify
> under spec §9.2 without depending on the reference application. A
> byte-golden fixture suite in this package pins the extraction to the
> reference implementation's exact output.

## The format/domain line

This core knows the **format**: envelope shapes, key order, conditional-spread
byte discipline, the §8.2 dual-chain hashing rules, and the signing mechanism.
Everything **domain-shaped** — capture vocabulary, profile derivations, source
registries, provenance graph walking — is the caller's: derived values arrive
as explicit inputs (`dataSources`, `provenance`, `producerProfile`,
`extensions`, …) and the core assembles them under the reference byte rules.

The verify-core primitives a producer-side layer consumes (`sha256Hex`,
`isBlobRef`, the canonicalization-rule URIs, the Q32 captureMethod vocabulary
table) are re-exported here, so such a layer needs a single declared
dependency.

## Vocabulary (2026-08-19 settlement)

The artifact this core builds is a **record package**. "Evidence" is retired
from the artifact/infrastructure brand role — a signed record shows *how* an
answer was produced, not that it is correct — and retained only for the
epistemic Question/Evidence/Claim role (spec §6.3, Appendix J).

Nothing existing breaks:

| Prior-era name | Canonical name | Status |
|---|---|---|
| `EvidencePackage` (type) | `RecordPackage` | `EvidencePackage` remains a **deprecated type alias** of `RecordPackage` — interchangeable in every position; removed no earlier than the next MAJOR. |
| `verifyEvidence` (verify-core) | `verifyRecord` | Still exported as a deprecated alias of the same function object. |

`buildCommitmentView` emits the §8.8.1 version field under its settlement-era
key, `protocolVersion`. Views published before a producer adopted this version
carry the same value under `evidenceProtocolVersion`, and that key stays valid
**forever** — it is frozen inside already-signed artifacts, where rewriting it
would invalidate the signature. Conformant verifiers accept either key, so a
mixed corpus verifies uniformly.

## Install

Node 22 or later.

```sh
npm install @typedstandards/produce-core
```

## I/O-free contract

This package depends on **no Node built-ins** and performs **no I/O**: no
network, no filesystem, no environment reads, no clock, no RNG (an ESLint
`no-restricted-imports` rule plus a browser-safety/determinism test enforce
it). It runs unchanged in a browser, on the edge, and in Node.

- **Determinism inputs are caller-supplied** — `packageId`, `createdAt`, and
  `signingKeyId` are arguments, which is what makes byte-golden testing (and
  reproducible pipelines) possible.
- **Key custody is the caller's** — `signEnvelopeHash` takes the private key
  (raw 32-byte seed or PKCS8 DER) and the `kid` as arguments. There is no
  environment probe and no default identity.
- **Not signing is first-class** — `buildEnvelope` returns a complete package
  plus its envelope hash with no signature; nothing in this package labels an
  unsigned result `sealed`/`public` or anything else.
- **Submission stays caller-side** — the RFC 3161 / Rekor codecs build request
  bytes and parse responses; POSTing them to a TSA or transparency log is the
  caller's I/O.

## Independent-producer walkthrough

A prospective adopter can emit a conformant, verifiable package with the two
published packages alone — no reference-application imports. The sequence
below builds a package, signs it with a locally held key, carries the proofs
in a §8.8.1 commitment view, and passes verify-core's §9.2 checks offline.

```js
import crypto from 'node:crypto'; // the CALLER's key custody, outside the core
import {
  buildEnvelope,
  signEnvelopeHash,
  buildCommitmentView,
} from '@typedstandards/produce-core';
import { verifyRecord } from '@typedstandards/verify-core';

// 1. The adopter's key and identity (custody is yours; the core never reads
//    an environment or embeds a default).
const seed = crypto.randomBytes(32); // Ed25519 seed
const kid = 'adopter:key-2026-07';
const signer = {
  bindingTier: 'organization',
  identifier: 'adopter:example-publisher',
  displayName: 'Example Publisher',
};

// 2. Assemble the envelope from your pipeline's data. Derived values
//    (dataSources, provenance, extensions, …) are yours to compute; the core
//    assembles them under the reference byte rules and hashes the result.
const { pkg, envelopeHash } = buildEnvelope({
  packageId: crypto.randomUUID(),
  createdAt: new Date().toISOString(),
  signingKeyId: kid,
  prompt: 'How many service requests were filed last year?',
  promptVisibility: 'full_text',
  // A rejected call stays a rejected call: an entry MAY carry `failed: true`
  // and a short `failureKind` label, and their absence means only that the
  // call was not recorded as failed.
  queries: [
    {
      tool: 'get_data',
      operationType: 'query',
      arguments: { select: 'count(*)', dataset_id: 'abcd-1234' },
      datasetId: 'abcd-1234',
      portal: 'data.example.gov',
    },
  ],
  dataSources: [
    {
      sourceId: 'open-data-portal',
      catalogType: 'catalog',
      portalUrl: 'https://data.example.gov',
      datasetId: 'abcd-1234',
      accessTimestamp: new Date().toISOString(),
    },
  ],
  cost: { promptTokens: 100, completionTokens: 20, totalTokens: 120, model: 'example/model-1' },
  skillMetadata: {},
  output: 'Around 400,000.',
  trace: { resourceSpans: [] },
  captureMethod: 'chat-flow-stream',
  producerProfile: 'ai-assisted-analysis/example-adopter',
  type: 'content/analysis/v1',
  signer,
});

// 3. Sign — or don't. Skipping this step leaves a complete unsigned package.
const signed = signEnvelopeHash(envelopeHash, seed, kid);

// 4. Publish your trust registry (an HTTPS JSON document you host) and carry
//    the proofs in the commitment view.
const registry = {
  keys: [
    {
      kid,
      publicKey: signed.publicKey,
      status: 'active',
      activatedAt: new Date().toISOString(),
      deprecatedAt: null,
      revokedAt: null,
      signerIdentity: signer,
    },
  ],
};
const sidecar = buildCommitmentView({
  packageHash: envelopeHash,
  signature: { ...signed },
  // Required, and never defaulted: the view is what a verifier resolves, so
  // the core will not assert a disclosure state you did not supply.
  visibility: 'public',
  captureMethod: 'chat-flow-stream',
  producerProfile: pkg.producerProfile,
  type: pkg.type,
  signer: pkg.signer,
  contentHash: pkg.contentHash,
  contentCanonicalization: pkg.contentCanonicalization,
  trustRegistryUrl: 'https://your-host.example/.well-known/typed-publisher.json',
});

// 5. Verify — any consumer runs the same §9.2 checks offline.
const result = await verifyRecord(
  { package: JSON.parse(JSON.stringify(pkg)), packageHash: sidecar.packageHash, signature: sidecar.signature },
  { registry },
);
console.log(result.hashMatch, result.signatureValid, result.keyTrust.status);
// -> true true active
```

Optional external proofs use the pure codecs the same way: POST
`buildTimestampRequest(envelopeHash)` to your TSA and store the token; POST
`JSON.stringify(buildRekorProposal(envelopeHash, signed.signature,
signed.publicKey))` to a transparency log and keep `parseRekorResponse`'s
fields in the commitment view so inclusion verifies offline. Its `integratedTime`,
`signedEntryTimestamp` and `logIndex` are `buildCommitmentView`'s `rekorIntegratedTime`,
`rekorSignedEntryTimestamp` and `rekorLogIndex`: with all three a verifier can use the
log's time.

## Layout nodes and `layoutNodeId`

`buildLayoutNode(input)` builds an unsigned `content/layout/v1` node (spec
§8.14) and its nodeId: the structural primitive, then the seven §8.14.1
payload fields (`name`, `version`, `appliesTo`, `order`, `disclosure`, `steps`,
`rendererVersion`), then `contentHash` under legacy-json/v1. A layout states how
a host's page arranges a node's parts; it carries no `targetNodeId` and no
`output`, and applying one changes no node's bytes. `packageId`, `createdAt`,
`signingKeyId` and `signer` are inputs, as for `buildAttestationNode`. Sign the
nodeId with `signEnvelopeHash` as for any node.

The builder throws an `Error` whose message starts `buildLayoutNode:` when the
payload does not meet the §8.14.1 table: a field missing or of the wrong type
(sub-members of `disclosure` and `steps` included), a `version` that is not an
integer of at least 1, an empty `appliesTo` or `order`, a repeated `order`
entry, or a member the table does not name. It does not check part names: the
names in `order`, `disclosure.order` and `steps.placement`, and
`rendererVersion`, are the renderer's vocabulary (§8.14.4). `CONTENT_LAYOUT` is
the type URI, re-exported from verify-core.

`buildAttestationNode` takes an optional `layoutNodeId` for
`attestation/publishes/v1` (§8.10.1): the nodeId of the layout the host rendered
the target with at release. It is emitted after `releasedAt` only when
supplied, so a publication attestation built without it has the bytes 0.8.0
emits; any other sub-type ignores it.

## Host nodes

`buildHostNode(input)` builds an unsigned `content/host/v1` node (spec §8.15,
hub ADR-0040) and its nodeId: a host's declaration of its own identity. The
node is the structural primitive, then the §8.15.1 payload fields present, in
the table's order (`hostIdentifier`, `claimTypesServed`, `filterPolicy`,
`governance`, `retention`, `requiresAdversarialEvalOnPublication`, `listIn`,
`displayName`, `recordsList`), then `contentHash` under legacy-json/v1. It
carries no `targetNodeId` and no `output`. `packageId`, `createdAt`,
`signingKeyId` and `signer` are inputs, as for `buildLayoutNode`. Sign the
nodeId with `signEnvelopeHash` as for any node.

Only `hostIdentifier` is required: an `https` origin in the §8.15.1 form, which
is `https://`, the host's name in lower case (an internationalized name in its
ASCII form), and `:` and the port only when the port is not 443, with no path,
query, fragment or trailing `/`. A declaration of `hostIdentifier` alone is
valid, and no index lists it; `listIn` and `displayName` are what an index
needs (§8.15.4), and the builder does not require them.

The builder throws a `HostNodeError` (its `name`; its `field` names the input
member; its message starts `buildHostNode:`) when the payload does not meet the
§8.15.1 table: `hostIdentifier` missing or not in that form; an optional field
of the wrong type; an empty `listIn`, or an entry of it not in that form; an
empty `displayName`; a `requiresAdversarialEvalOnPublication` object without
each of `required`, `minOverallScore` and `minEvaluatorBindingTier`, with one
of the wrong type, or with another member; or an input member the table does
not name, `type` among them. An address field (`filterPolicy`, `governance`,
`recordsList`) is checked as a string only. `CONTENT_HOST` is the type URI,
re-exported from verify-core.

A host serves its declaration's commitment view, with the package inline, at
`/.well-known/typed-host.json` (§8.15.3); `@typedstandards/cli`'s `declare`
and `view` make that file.

## Non-goals

- **No key custody** — keys are arguments, never stored, generated, or probed.
- **No storage** — nothing is persisted; the caller owns rows, blobs, hosting.
- **No submission I/O** — no `fetch` anywhere; TSA/transparency-log submission
  is caller-side (the codecs are pure request/response builders/parsers).
- **No domain vocabulary** — profile labels, capture methods, and namespaces
  are opaque strings/values here; their vocabularies live in profiles (spec
  §8.6) and in the caller's domain layer.

## License

MIT © Nathan Storey

[ts]: https://typedstandards.org
[vc]: https://www.npmjs.com/package/@typedstandards/verify-core
