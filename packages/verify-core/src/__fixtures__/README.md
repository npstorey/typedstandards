# Fixtures

## `repeated-member-name.bundle.json`, a negative vector

A signed commitment bundle whose package's JSON text repeats a member name within an
object, which a verifier refuses (specification §8.2, §9.2 check #1;
typedstandards#145).

- **Source:** `apps/web/src/lib/__fixtures__/q15-self-certified.json`, the minted
  interop bundle: a package under `raw-bytes/v1`, signed by a self-certifying key
  generated for that fixture (its README and mint program are beside it).
- **Derivation:** one line inserted before the source's line 66, the package's
  `summary` member: a second `summary` member with other text, in the package object.
  Nothing else changes; the vector is the source plus that one line (72 lines, 71 in
  the source).
- **What it keeps:** parsed by `JSON.parse`, which keeps the last occurrence of a
  repeated name, it is the source's value, so its package gives the source's envelope
  hash (`9a53cd8ee701f2361cdcf353604bbcde43679f9a55c7cd3759db64d2b7e31dde`, the
  bundle's `packageHash`, which its signature covers) and the source's content hash
  (`f189b442e23fbdb0b3f0d1b065a2afb59172f0d6b4a1e7bb661b0b940cc59928`). Under
  `raw-bytes/v1` the content hash covers `output` alone; the envelope hash covers the
  whole package, `summary` included.
- **What a strict parse reports:** `parseStrictJson` throws `RepeatedMemberNameError`
  with the member name `summary` and the JSON Pointer `/package`.

`repeated-member-name.test.ts` asserts each of these, and pins the file's SHA-256. The
CLI, host-core and web tests read the vector from here.

## `civicaitools-v1-guidance-bundle.json`, the subtype's guidance bundle

A byte-identical copy of the `ai-assisted-analysis/civicaitools-v1` guidance bundle,
revision 6 (2026-12-08), whose address and SHA-256 the subtype table's row pins
(`PRODUCER_PROFILE_SUBTYPES` in `src/profiles.ts`; specification §8.6, hub ADR-0038's
amendment of 2026-12-08).

- **Source:** `docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json` in the hub
  repository (`npstorey/civic-ai-tools`): revision 6 at tree
  `e70ca0968697c4e6c602243db33f2cbe2bd761a6`, the tree of merge commit
  `a2278fbfb6464e0b628e160ab119c18d13283b5b`, which the tag `v0.1.19-typed-standards-spec`
  names. The row's URL is that file's raw address at the tag.
- **Derivation:** none. The bytes are the source's, written with
  `git show a2278fbfb6464e0b628e160ab119c18d13283b5b:docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json`;
  the git blob is the source's (`4b8ae3bc0e8f6dcd03c8b6c06c0175dea38f67c8`), 91,530 bytes.
- **What it pins:** SHA-256 `e1f6ddf5255f7cc9b172ac9077457df93624f37c2224b7a0a61d82fc0f128a19`,
  the digest ADR-0038's amendment of 2026-12-08 records and the row carries. Revision 5's
  (`9946c58f…23d5`, at tag `v0.1.17-typed-standards-spec`) is the one the amendment of
  2026-11-13 records, revision 4's (`4c623892…5c81`, at tag `v0.1.16-typed-standards-spec`)
  the one the amendment of
  2026-11-12 records, revision 3's (`db817570…f016`, at tag `v0.1.15-typed-standards-spec`)
  the one the amendment of 2026-11-07 records, revision 2's (`45bf3ab4…eb9b`, at tag
  `v0.1.14-typed-standards-spec`) the one the amendment of 2026-11-02 records, and revision
  1's (`724e399e…a281`, at tag `v0.1.13-typed-standards-spec`) the one ADR-0038 §5 records.

`producer-profile-subtypes.test.ts` asserts the copy's SHA-256 against the row, and its
`subtype`, `url` and `contentProfiles.admits` against the row's key, URL and admitted set.
No test fetches the URL. A later revision of the bundle replaces this copy and the row's
pin in one change.

## `civicaitools-v2-guidance-bundle.json`, the v2 subtype's guidance bundle

A byte-identical copy of the `ai-assisted-analysis/civicaitools-v2` guidance bundle,
revision 1 (2026-12-20), whose address and SHA-256 the subtype table's row pins
(`PRODUCER_PROFILE_SUBTYPES` in `src/profiles.ts`; specification §8.6, hub ADR-0041,
under ADR-0038 §5's rule).

- **Source:** `docs/profiles/ai-assisted-analysis/civicaitools-v2/bundle.json` in the hub
  repository (`npstorey/civic-ai-tools`): revision 1 at tree
  `94d0dc4d80cd301242a6f49e28a035d5a700bd45`, the tree of merge commit
  `2ed92d65582e4f804bea80168f752b721a7fb670`, which the tag `v0.1.20-typed-standards-spec`
  names. The row's URL is that file's raw address at the tag.
- **Derivation:** none. The bytes are the source's, fetched from the row's URL (the raw
  address at the tag); the git blob is the source's
  (`715e0c12d3c9947daf2039b997548f836af778f1`), 101,626 bytes.
- **What it pins:** SHA-256 `3f4a3b7565c9724d10cb568676e3ae0ca4993b855716d5dce9b7d575230c493b`,
  the digest the row carries.

`producer-profile-subtypes.test.ts` asserts the copy's SHA-256 against the row, and its
`subtype`, `revision`, `url` and `contentProfiles.admits` against the row's key, revision 1,
the row's URL and the admitted set. No test fetches the URL. A later revision of the bundle
replaces this copy and the row's pin in one change.

## `rekor-signed-entry.json`, a log's signed time

What the transparency log signed about one published record's entry: the entry's id, the
log's id, the time the log accepted it, its position in the whole log, and the log's
signature over those and the entry's body (specification §8.3.3).

- **Source:** the reply of the public log's API for the entry
  (`https://rekor.sigstore.dev/api/v1/log/entries/<entryId>`), read on 2026-12-27.
- **Derivation:** four members copied as they are, `verification.signedEntryTimestamp`
  under its own name, and the reply's one key as `entryId`. The reply's `body` and
  `verification` are left out: the entry's body and an inclusion proof for it are in
  `packages/cli/fixtures/host-served/770ed52e2abfc0c7d4626953c9f715c11a50e63bd911fa2bed56b77a76fe0ee7.proofs.json`,
  and the body there equals the reply's.
- **What it pins:** the signed text is the RFC 8785 form of `body`, `integratedTime`,
  `logID` and `logIndex`, and that `logIndex` (3339802570) is the entry's place in the
  whole log, not the one in its inclusion proof (3217898308).

`rekor-time.test.ts` reads it. No test fetches the entry.
