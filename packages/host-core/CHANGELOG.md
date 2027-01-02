# Changelog — @typedstandards/host-core

Factual record of what changed per published version. Check numbers (#1–#17)
refer to the Typed Standards specification §9.2 verification sequence.

## 0.1.10 — 2027-01-02

**A patch**: no export changes, and `build` writes what it wrote. `verify` reads two more inputs for a record's
lifecycle status, so it can read a served record differently, and can fail one that passed 0.1.9.

- **The served key document** (specification §8.10.1). `verify` uses the registry the host serves to match an
  attestation's key to its signer, and to find the signer of a package that names none. `build` reads the registry
  it writes in the same way.
- **The view's `lifecycle` member** (§8.10.4). `verify` reads the status from it when no `withdraws`, `reinstates`
  or `supersedes` attestation in the bundle names the record. When the member states a withdrawal, reinstated or
  not, the record's line says that the status is the host's own statement, which no signature covers, and the `ok:`
  line names the member. A member that is not an object, or whose `withdrawnAt`, `withdrawnReason`, `reinstatedAt`
  or `reinstatedReason` is neither a string nor null, fails the record.
- **What an existing host sees.** Where `build` wrote every served file, nothing changes: `build` writes the same
  bytes, `check` passes, and `verify` prints the same lines. Where a registry or a bundle was written another way,
  a record fails if `records.json` does not state the status that `verify` now reads.

## 0.1.9 — 2026-12-29

**A patch**: no export changes, `build` writes what it wrote, and `verify` prints what it printed for every
record that passes.

- **`verify`, a served record whose package names no signer:** the lifecycle status on its line counts an
  attestation that the record's own key signed, whatever signer it names. `verify` reads a record's lifecycle from
  its bundle alone, as `build` does: it gives verify-core's `lifecycleTargetOf` no registry, so for such a package
  the record's own key decides (specification §8.10.1). Such a record fails, as before, since the index states a
  signer and the package has none; `build` refuses it.
- `@typedstandards/verify-core` moves to `^0.20.0`.

## 0.1.8 — 2026-12-29

**A patch**: no export changes, and `build` writes what it wrote. `verify` can now fail a served record on
checks #7 and #8, so a host that passed 0.1.7 can fail this version.

- **`verify` reads checks #7 and #8**: the `rfc3161Timestamp`, `rekorInclusionProof` and `rekorEntryBody` a
  served view carries are checked offline. One that does not hold for its record fails it, with a line such as
  `#7 rfc3161 failed (imprint_mismatch)` or `#8 rekorCheck failed (root_mismatch)`; one that is absent,
  incomplete or not confirmed does not. A timestamp or an entry body that is present, not null and not a string
  fails the record with a line that names the member. `verify` still sends no request, so a view's `rekorEntryId`
  is not looked up.
- The statuses that fail a record are read from verify-core's `rejectingChecks`, the table of specification
  §9.1.1. The stricter rules stay: #1 reads `verified`, #2 `true`, and #5 `active` when a registry is served.
- `build` names each bundle or registry at its paths that is not part of the build, on a `LEFT` line. It still
  deletes nothing and exits 0; `check` fails on the same files, as before.
- `@typedstandards/verify-core` moves to `^0.19.0`.

## 0.1.7 — 2026-12-28

**A patch**: no export changes, and `build` writes what it wrote. `verify` can now fail a served record on
check #15.

- **`verify` reads check #15**: a served record whose `metadata.captureMethod` is not in the vocabulary of its
  Producer Profile fails, with the line `#15 captureMethodVocab captureMethod_unknown`. A profile that does not
  resolve, or a record with no capture method, does not fail.
- It moves to `@typedstandards/verify-core` `^0.18.0` and `@typedstandards/produce-core` `^0.11.0`.
  verify-core's CHANGELOG states what checks #2, #4, #5, #10 and #14 read differently; `verify` reads
  neither #7 nor #8.

## 0.1.6 — 2026-12-27

**A patch**: documentation, two error messages, and checks that could not fire. No export, output or exit
code changes.

- **The README, the source comments and two error messages no longer name 0.1.0
  (typedstandards#133).** Each statement holds for every version since, so it is made
  without one. The messages are `build`'s for a second signer under a registry, which now
  ends `every record under a registry has one signer`, and `parsePolicy`'s for `unmatched`,
  which now ends `the only mode`. What each refuses and the exit codes are unchanged.
- **`registryFor`'s own checks for `createdAt` and the signer are removed.** `buildHost`
  loads every record first, and since 0.1.1 the load refuses a package that lacks either,
  so they could not fire. No output changes; a test pins the load's refusal.

## 0.1.5 — 2026-12-21

The A4 release (npstorey/civic-ai-tools#346). **A patch**: its one change is the move to
`@typedstandards/verify-core` `^0.17.0`, through which it takes verify-core's
`ai-assisted-analysis/civicaitools-v2` subtype row.

## 0.1.4 — 2026-12-03

The TS-INDEX release (typedstandards#188). **A patch**: no new export and no change to what it
builds, checks or reports. It moves to `@typedstandards/produce-core` `^0.10.0` and
`@typedstandards/verify-core` `^0.16.0`. `verify` fails a served record on the alarm statuses of
checks #1, #2, #4, #5, #6, #9 and #14 only, as before: check #12's new `ok` for a `content/host/v1`
node is not one `verify` reads.

## 0.1.3 — 2026-10-30

The R10 release (civic-ai-tools#289). **A patch**: no new export and no change to what it builds,
checks or reports. It moves to `@typedstandards/verify-core` `^0.15.0`. `verify` fails a served
record on the alarm statuses of checks #1, #2, #4, #5, #6, #9 and #14 only, as before: check #17
is never a failure, and check #16's one changed reading is not one `verify` reads.

## 0.1.2 — 2026-10-16

The W5 release (civic-ai-tools#260, shipped in #147). **A patch**: no new export. It moves to
`@typedstandards/produce-core` `^0.9.0` and `@typedstandards/verify-core` `^0.14.0`, through which
check #12 reads `ok` for a `content/layout/v1` node, and it refuses a JSON text that repeats a member
name (below).

- **A JSON text that repeats a member name within an object is refused (typedstandards#145;
  specification §8.2, §9.2 check #1).** `parseJsonFile`, host-core's one JSON reader, parses
  with verify-core's `parseStrictJson`. The refusal covers every file host-core reads: the
  manifest (`host.json`) and the signed documents and carried nodes `build` and `check` read,
  and the bundles, registry and index (`records.json`) `verify` and `links` read. The
  `HostError` reads `<file> is not I-JSON (RFC 7493): the member name "<name>" is repeated in
  the object at JSON Pointer "<pointer>"`. `build` stops on such an input; `verifyServed`
  fails the record whose bundle it is, before any hash is computed, and a registry or index
  that repeats a name fails as an unreadable one does. host-core's own serialization never
  writes one. A text with no repeated name is read exactly as before. verify-core 0.14.0
  exports `parseStrictJson`.

## 0.1.1 — 2026-09-29

A patch (typedstandards#125, HOST CORE P3 fix, finding F1): `buildHost` no longer
writes an index that its own `parseIndex` refuses. No new export.

- **The index's `type`** is verify-core's `resolvePackageType` reading of the
  package. A package signed with no `type` (the legacy chain, which the CLI's `sign`
  produces from an input with no `type`) is listed as `content/analysis/v1`, per
  spec §8.8.1, where 0.1.0 wrote `""`. That index was refused by `parseIndex`, so
  `verify` and `links` exited 2 on what `build` and `check` had accepted. A display
  rule naming `content/analysis/v1` now displays such a record.
- **`verifyServed`** compares the index's `type` with the same resolution, not with
  the package's raw `type`.
- **`buildHost` refuses** a package with no `metadata.createdAt` or no
  `signer.identifier` with a `HostError` naming the record and the field (the bin
  exits 2), where 0.1.0 wrote `""` for `createdAt` when no registry was served, and
  refused a missing signer through produce-core's or the registry's message.
- Every served bundle and registry is unchanged, and an index entry for a package
  with a non-empty `type` is byte-identical to 0.1.0's.

## 0.1.0 — 2026-09-29

The first version (typedstandards#125, HOST CORE P1): a static-host library and the
`typedstandards-host` bin over `@typedstandards/produce-core` `^0.8.0` and
`@typedstandards/verify-core` `^0.13.0`, with no third runtime dependency. Node ≥ 22.

- **`buildHost`** builds each bundle with produce-core's `buildCommitmentView` from
  what the CLI's `sign` and `withdraw` print, plus the registry copy when a registry
  is served and the package; no `lifecycle` summary (G0 D1, D2). It writes the key
  registry (one signer per registry in 0.1.0) and the index v1, `records.json`,
  whose statuses are verify-core's `verifyLifecycleChain` reading of the carried
  attestations (G0 D6, D12). Input is one host manifest, `host.json`; `visibility`
  is host-wide.
- **`checkServed`** compares a fresh build with the served directory byte for byte.
- **`verifyServed`** verifies every served record offline with verify-core's
  `verifyRecord`, with the global and the injected fetch blocked and counted. Its
  first line names no Node or core version.
- **`displayOf` and `parsePolicy`**: a JSON display policy matching on `signer`,
  `type`, `status` and named `extensions` keys; a status outside
  `LIFECYCLE_STATUSES` and an unmatched record are refused, and `superseded` is
  displayed only when a rule names it (G0 D5, D9).
- **`linksFor`**: verifier links and HTML and Markdown badge snippets in
  typedstandards.org's percent-encoded `?url=` form, with the builders copied from
  `apps/web/src/lib/badge-asset.ts` (G0 D14).
- **The bin**, `typedstandards-host`: `build`, `check`, `verify` and `links`. Its one
  Node entry, `node/main.ts`, is pinned in the purity guard's `NODE_ENTRIES`.
- Verified against a fixture captured from a public worked example: 52 of 52 served
  bundles and its registry rebuild byte for byte.
