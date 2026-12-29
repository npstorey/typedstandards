# @typedstandards/verify-core

The portable, **browser-safe** verification core for [Typed Standards][ts] record
packages — the spec §9.2 check suite, factored so it runs **identically** on a
server (e.g. civicaitools.org's verify route) and in the browser (the
typedstandards.org client-side verifier). One implementation, so a tampered
package fails the same way wherever it is checked.

> Originally extracted from `civic-ai-tools-website` (#116 WS2) and published here
> (#116 WS3) so every consumer depends on **one versioned source** that cannot
> drift.

## Install

Node 22 or later.

```sh
npm install @typedstandards/verify-core
```

## Browser-safety contract

This package depends on **no Node built-ins**. There is no `node:crypto` / `fs` /
`path` / `process` / `Buffer` anywhere in the source (an upstream ESLint
`no-restricted-imports` rule enforces it). It runs unchanged in a browser, on the
edge, and in Node.

- **Hashing** — [`@noble/hashes`][nh] (SHA-256/512). Digests are byte-identical to
  Node's `crypto.createHash`.
- **Signatures** — [`@noble/curves`][nc] Ed25519 / Ed25519ph, with algorithm
  dispatch (a signature verifies only under the scheme it was made with). Raw key
  bytes come from a fixed-prefix SPKI slice, not `crypto.createPublicKey`.
- **Canonicalization** — RFC 8785 JCS via [`canonicalize`][cz].
- **Network is injected** — every check that touches the network takes a
  `FetchLike` (defaulting to `globalThis.fetch`, read at call time). The server
  injects its `fetch`, the browser injects `window.fetch`, tests inject a stub.

> **Fetch note.** A `FetchLike` should issue **plain GETs with no custom request
> headers**. A custom header makes the request non-simple and triggers a CORS
> preflight; a preflight `OPTIONS` against a host that redirects can be rejected
> there, so a plain GET avoids that failure mode — e.g. civicaitools.org's
> site-wide 307 to its canonical host. That's necessary but not sufficient in a
> browser, though: a cross-origin redirect response must itself carry CORS
> headers, or the fetch fails regardless of the request's simplicity.
> Server-side/Node fetches follow redirects without that constraint.

## Usage

```ts
import { verifyRecord, type VerifyInput, type TrustRegistry } from '@typedstandards/verify-core';

const input: VerifyInput = {
  package: pkg,            // the parsed package JSON
  packageHash,            // the claimed envelope hash
  signature,              // { signature, publicKey, algorithm?, kid? }
  rfc3161Timestamp,       // optional
  rekorEntryId,           // optional
  lifecycle,              // optional sidecar lifecycle state
};

const result = await verifyRecord(input, {
  registry,               // a TrustRegistry (fetched from the package's trustRegistryUrl)
  fetch: globalThis.fetch,
});
// result carries the per-check verdicts: hashMatch, signatureValid, keyTrust,
// contentHash, typeResolution, signerIdentity, lifecycle, ...
```

> **Parse the package's text with `parseStrictJson`.** A record package's JSON text is
> I-JSON (RFC 7493), so a verifier refuses a text that repeats a member name within an
> object, before any hash is computed (spec §8.2, §9.2 check #1). `JSON.parse` keeps the
> last occurrence and drops the others, and `verifyRecord` takes the parsed object, so it
> cannot see a repeat. `parseStrictJson(text)` (a string, or bytes decoded as UTF-8)
> throws `RepeatedMemberNameError`, with `memberName` and `pointer` (the JSON Pointer of
> the object), on a repeated name, and otherwise returns what `JSON.parse` returns.

> **`verifyEvidence` is the same function.** The 2026-08-19 vocabulary settlement
> renamed the entry point to `verifyRecord` (spec Appendix J) — "evidence" is
> retired from the artifact/infrastructure brand role and kept only for the
> epistemic Question/Evidence/Claim role. `verifyEvidence` is still exported as a
> **deprecated alias of this exact function object**, so existing code keeps
> working unchanged and returns identical results. The alias is removed no
> earlier than the next MAJOR version; new code should use `verifyRecord`.

The barrel (`.`) also exports the individual check functions
(`recomputePackageHash`, `verifySignature`, `verifyKeyTrust`, `verifyContentHash`,
…), the canonicalization primitives (`computeEnvelopeHash`,
`computeContentHashSha256`), and every status vocabulary type — so a consumer can
drive the checks one-at-a-time and render the math as it resolves.

## Check depth

Every check in the spec §9.2 sequence runs fully client-side, including the three
that shipped at reduced depth in v0.1:

- **#7 RFC 3161 timestamp** — full cryptographic verification: token parsing,
  message-imprint match, TSA signature, and certificate-chain validation with
  strict RFC 5280 checks to a pinned root (FreeTSA EC-P384 leaf → RSA-4096
  root).
- **#8 Rekor transparency log** — cryptographic Merkle inclusion-proof
  verification from the proof carried with the package, against Rekor's pinned
  public key; no live call to Rekor required. The log's time for the entry is
  used (check #5, for a `deprecated` key) only when the log's own signature over
  it verifies: pass `rekorIntegratedTime`, `rekorSignedEntryTimestamp` and
  `rekorLogIndex`, and read `rekorTime`.
- **#10 lifecycle** — independent verification of the signed lifecycle
  attestation chain, including reachability from the package node.
  `lifecycleTargetOf` gives the signer the chain is matched against, for a package that
  names none too (specification §8.10.1). A host-reported state (`input.lifecycle`) is
  read only when no `withdraws`, `reinstates` or `supersedes` names the record, and the
  result then reads `source: 'legacy-columns'`: no signature covers it (§8.10.4).

Verification is offline-first: from a self-contained commitment bundle the full
sequence runs with zero network access (demonstrated by a hermetic,
network-blocked test in this monorepo). Trust anchors (the TSA certificate
chain and the Rekor log public key) ship pinned in the source with capture
dates and rotation notes. See `CHANGELOG.md` for how each check reached full
depth across 0.2.0–0.6.0.

## License

MIT © Nathan Storey

[ts]: https://typedstandards.org
[nh]: https://github.com/paulmillr/noble-hashes
[nc]: https://github.com/paulmillr/noble-curves
[cz]: https://github.com/erdtman/canonicalize
