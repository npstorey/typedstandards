# @typedstandards/cli

Sign, withdraw, attest to, build a commitment view for, and verify
[Typed Standards](https://typedstandards.org) records from the command line, and sign
a host's declaration of its own identity. It is a
thin program over the two reference cores, [`@typedstandards/produce-core`](https://www.npmjs.com/package/@typedstandards/produce-core)
and [`@typedstandards/verify-core`](https://www.npmjs.com/package/@typedstandards/verify-core):
every hash and signature comes from them, so a record this CLI signs is byte for byte
the record produce-core builds from the same input.

It is non-interactive and has no domain vocabulary. You supply the record's type,
producer profile, capture method, extensions and sources as input values. It reads
JSON, prints one JSON document on stdout, prints diagnostics on stderr, makes no
network request, and writes no file.

Every JSON file it reads, a record or a producer input, must be I-JSON (RFC 7493;
specification §8.2): a text that repeats a member name within an object exits 2,
naming the flag, the file, the member name and the JSON Pointer of the object. Such a
record is not reported `altered`; it is refused before any hash is computed.

## Install

Node 22 or later.

```sh
npm install --global @typedstandards/cli   # then: typedstandards <command>
npx @typedstandards/cli <command>           # or without installing
```

## The signing key

`sign`, `declare`, `withdraw` and `attest` read the signing seed from one environment variable:

```
TYPEDSTANDARDS_SIGNING_SEED_B64   the standard base64 of a 32-byte Ed25519 seed (44 characters, ending in "=")
```

The seed is never an argument. The CLI never prints it and never writes it. A missing
or malformed variable exits 3 with a message that names the variable and not its
value. `view` and `verify` never read it.

The CLI derives the signer's key-derived identifier (a `did:key`) from the seed. Keep
the seed in a secret store, and let the store put it into the environment of the one
command that needs it. With 1Password's CLI, an env file holds a reference and never a
value:

```sh
# sign.env
TYPEDSTANDARDS_SIGNING_SEED_B64=op://<vault>/<item>/<field>
```

```sh
op run --env-file=sign.env -- typedstandards sign --input record.json --output-file notebook.ipynb
```

A new seed is 32 random bytes, for example `openssl rand -base64 32`, stored straight
into the secret store.

The [core-satellite example](https://github.com/npstorey/typedstandards-core-satellite-example)'s
env file names its variable `SIGNING_SEED_B64`; this CLI reads
`TYPEDSTANDARDS_SIGNING_SEED_B64`.

A program that wraps the CLI (a Python package, a notebook helper) spawns it with the
inherited environment and never holds the seed itself.

## Commands

### `sign`

```sh
typedstandards sign --input <file|-> [--output-file <path> [--output-url <url> [--content-type <type>]]]
```

`--input` is an envelope input as JSON: the shape produce-core's `buildEnvelope`
takes (`EnvelopeInput`), so produce-core's reference fixtures drive this command's
tests. The record's output comes from one of three places:

- **the input's own `output`**, a string or a BlobRef, used as given;
- **`--output-file <path>`**, the file's bytes as inline text under `raw-bytes/v1`.
  The input must have a `type`, since `raw-bytes/v1` is a v0.1 rule. The file must be
  exact UTF-8 (a byte-order mark is kept), and its SHA-256 is the record's
  `contentHash.sha256`;
- **`--output-file <path> --output-url <url>`**, a BlobRef to the file's bytes
  (`ref` is their SHA-256, `size` their length, `contentType` from `--content-type`,
  default `application/octet-stream`). The file need not be text. On an input with a
  `type`, the rule is `raw-bytes/v1` unless the input names another: the record's
  `contentHash.sha256` is the hex of the BlobRef's `ref`, the file's SHA-256, as when
  it is signed inline. `verify --blob <path>` then checks the file's bytes against the
  reference. An input naming another rule keeps it, and an input with no `type` is
  signed on the legacy chain, which carries no rule. This default is a change from
  0.1.0, which signed a typed input by reference with no rule named under
  `legacy-json/v1`.

The CLI fills these fields only when the input omits them:

| Field | Filled with |
|---|---|
| `packageId` | a random UUID |
| `createdAt` | the current UTC time |
| `signingKeyId` | the seed's `did:key` |
| `signer.identifier` (when `signer` is given) | the seed's `did:key` |

The printed package carries every filled value, so running again with the same
values and the same seed reproduces the output byte for byte. Supply `packageId` and
`createdAt` to make a CI run reproducible in advance. Everything else is signed as
given.

A key that produce-core would drop is refused, not signed around: an unknown key at
the top level, or in `queries[]`, `cost` or `skillMetadata`, exits 2 and names the
key. `extensions` are opaque and signed as given.

**`vcsRef`** names the source revision the record was produced from, and is signed
as given at the envelope's top level:

```json
"vcsRef": {
  "repoUrl": "https://git.example.com/example/analysis",
  "commitSha": "0123456789abcdef0123456789abcdef01234567",
  "path": "notebooks/analysis.ipynb",
  "ref": "refs/heads/main"
}
```

`repoUrl` and `commitSha` are required non-empty strings; `path` and `ref` are
optional strings; any other key exits 2 and names it. `vcsRef` is signed on v0.1
envelopes only, so an input with no `type` that carries it exits 2. The signature
covers the assertion, not that the revision exists.

`sign` verifies its own result offline with verify-core before printing
`{package, envelopeHash, signature}`. If that verification fails, it exits 1 and
prints nothing on stdout.

### `declare`

```sh
typedstandards declare --input <file|->
```

Signs a host's declaration, a `content/host/v1` record (specification §8.15, hub
ADR-0040), built by produce-core's `buildHostNode`. The input is one JSON object:

| Field | Required | Value |
|---|---|---|
| `hostIdentifier` | yes | the host's `https` origin: `https://`, the name in lower case (an internationalized name in its ASCII form), `:` and the port only when it is not 443; no path, query, fragment or trailing `/` |
| `signer` | yes | as for `withdraw`: `bindingTier` and `displayName`, and `identifier`, filled as for `sign` when absent |
| `listIn` | to be listed | the indexes the host asks to be listed in, each named by its origin, for example `["https://typedstandards.org"]` |
| `displayName` | to be listed | the name the host writes for an index to show; not `signer.displayName` |
| `recordsList`, `filterPolicy`, `governance` | no | addresses: the host's records list, filter policy and governance documentation |
| `claimTypesServed` | no | the `type` values of the records the host serves |
| `retention` | no | `"indefinite"`, or a duration |
| `requiresAdversarialEvalOnPublication` | no | `true`, `false`, or `{required, minOverallScore, minEvaluatorBindingTier}`, each floor `null` for none |
| `type` | no | `content/host/v1` when present |
| `packageId`, `createdAt`, `signingKeyId` | no | filled as for `sign` when absent |

Any other key exits 2 and names it, and a field produce-core refuses exits 2 with its
`buildHostNode:` message. A declaration with `hostIdentifier` alone is valid; an index
lists a host only when `listIn` names it and `displayName` is present, among its other
rules (§8.15.4). `declare` verifies its own result offline before printing
`{package, envelopeHash, signature}`, the shape `sign` prints, so `view` and `verify`
read it.

### `withdraw`

```sh
typedstandards withdraw --input <file|->
```

Signs an `attestation/withdraws/v1` for a record with the same key path. The input
names `targetNodeId` (the record's envelope hash), `reason` and `signer`. It may also
name `effectiveAt`, `packageId`, `createdAt` and `signingKeyId`, filled as for `sign`
when absent. For the withdrawal to change the record's status, `signer.identifier`
must be the record's own; for a record whose package names no signer, the record's own
key must sign it (specification §8.10.1). Prints `{node, nodeId, signature}`, the shape
`view` carries. A correction is a withdrawal plus a new record.

`attest` signs the other lifecycle and claim-to-claim sub-types.

### `attest`

```sh
typedstandards attest --input <file|->
```

Signs an `attestation/supersedes/v1`, `attestation/revises/v1`,
`attestation/reinstates/v1`, `attestation/corroborates/v1` or
`attestation/contradicts/v1` on the same key path.
The input is one JSON object naming `type`, `targetNodeId` (the record's envelope
hash), `signer` and that type's payload (spec §8.12.1):

| `type` | Payload | Authorization rule |
|---|---|---|
| `attestation/supersedes/v1` | `successorNodeId`, the new record's envelope hash | publisher-only; the record reads `superseded` |
| `attestation/revises/v1` | `successorNodeId`, this revision's envelope hash | publisher-only; the status does not change |
| `attestation/reinstates/v1` | `priorWithdrawalNodeId`, the `nodeId` that `withdraw` printed; `reason`, optional, a non-empty string | publisher-only; the withdrawn record reads `active` |
| `attestation/corroborates/v1` | `scope`, a non-empty string; `reasoning`, optional, a string or an object | any signer with a bound key |
| `attestation/contradicts/v1` | `scope`; `reasoning`, optional | any signer with a bound key |

For example:

```json
{
  "type": "attestation/supersedes/v1",
  "targetNodeId": "<the old record's envelope hash>",
  "successorNodeId": "<the new record's envelope hash>",
  "signer": { "bindingTier": "pseudonymous", "displayName": "Example signer" }
}
```

It may also name `packageId`, `createdAt` and `signingKeyId`, filled as for `sign`
when absent. Each type takes only its own fields: any other key exits 2 and names it.
`withdraws` is `withdraw`'s. `endorses` is not signed: it stays reserved until the
specification defines its role check.

`attest` verifies the node offline with verify-core's `checkAttestationNode` before
printing `{node, nodeId, signature}`, the shape `view` carries. The node's integrity
and signature must hold, and a `did:key` signer identifier must be the seed's own:
one naming another key exits 1 with nothing on stdout. Any other identifier prints.
A publisher-only node is checked with the seed's key as the record's; an
any-with-binding node is checked with no trust registry, so a non-`did:key`
identifier reads `key_unbound` (attention), printed on stderr, exit 0: a verifier binds
it only through a registry fetched from its declared URL. A `supersedes` or a
`reinstates` moves the record's status only when `signer.identifier` is the record's own and a verifier can
bind the signing key to it: by derivation for a `did:key`, and otherwise through the
record's own signing key or a registry fetched from its declared URL. When the record's
package names no signer, one that the record's own key signed counts, whatever
`signer.identifier` it gives (specification §8.10.1); `view` and `verify` read it so.

**What a `reinstates` lifts.** It returns the record to `active` only when its
`priorWithdrawalNodeId` is the `nodeId` of the latest withdrawal before it that the
record's own signer made. "Before" is by `createdAt`, as a time, then by `nodeId`. `attest`
does not have the withdrawals, so it cannot check the pointer. `view` and `verify` do: one that
names another node reads `reinstatement_unmatched`, and the status does not move. One whose
`targetNodeId` names another record changes nothing for this one.

**A `createdAt` that cannot be read**, because it is absent or is not an RFC 3339 date-time.
A withdrawal by the record's own signer with such a date stands: no `reinstates` lifts it, one
that names it included, and no `supersedes` replaces it. A `reinstates` with such a date lifts
nothing and reads `reinstatement_unmatched`.

### `view`

```sh
typedstandards view --signed <file> --visibility <state> [--attestation <file>]... [--withdrawal <file>]...
                    [--trust-registry-url <url>] [--package-url <url>] [--title <text>]
```

Builds the commitment view a host serves, with produce-core's `buildCommitmentView`,
and prints it with the signed package inline. Every signed claim in the view is copied
from the package; the flags supply only what a host decides. `--visibility` is
required and never defaulted. For a self-certifying signer (a `did:key` at
`bindingTier` `pseudonymous`) the view omits `trustRegistryUrl`; any other signer
needs `--trust-registry-url`, and so does a host's declaration, whatever its signer:
its file names the host's trust registry (hub ADR-0040 §C).

`--attestation` carries a signed attestation node, `{node, nodeId, signature}`, into the
view's `lifecycleAttestations` unchanged; `--withdrawal` is an alias, and both may be
given. Each node must target this record. `view` carries a node of any type except
`corroborates`, `contradicts` and `endorses`; each of those exits 2, since this version
carries no claim-to-claim node in a view. `withdraw` signs `withdraws`, and `attest`
signs `supersedes`, `revises` and `reinstates`. No command here signs the other types
`view` carries, `publishes` and `locatedAt` among them: another tool makes those, such as
one that calls produce-core's `buildAttestationNode` and `signEnvelopeHash`.

The view's `lifecycle` is what verify-core's `verifyLifecycleChain` reads from the
carried `withdraws`, `reinstates`, `supersedes` and `revises` nodes: `active`,
`withdrawn`, or `superseded` with the successor's envelope hash. A carried `publishes`
or `locatedAt` node does not change `lifecycle`, and `verify --json` leaves it out of
`lifecycle.chain`. `view` and `verify` check its integrity and signature. They do not
read its signer: one signed by a key other than the record's is carried with no message.

`view` builds no view of a record that does not verify, or with a carried node that does
not.

### `verify`

```sh
typedstandards verify --input <file|-> [--package <file>] [--blob <file>]... [--json]
```

Runs verify-core's checks offline over what `sign` or `view` printed, or over the
commitment view a host serves, and prints `{ok, nodeId, failures}`. `--json` adds
`checks` (verify-core's full result, every check's fields) and `lifecycle` (the
lifecycle resolution from the carried lifecycle attestations, or from the view's
`lifecycle` member as stated below). `--package` names the
package's file when the view does not carry it inline. `--blob` supplies a referenced
file's bytes. Files are matched to the record's BlobRefs by SHA-256; when exactly one
file and one reference are left over, they are paired, so a changed file reads as a
mismatch.

**What a host serves.** A host serves produce-core's `buildCommitmentView` with keys
`view` does not emit. `verify` reads six of them: the RFC 3161 token
(`rfc3161Timestamp`, check #7); the transparency-log inclusion proof with its entry
body (`rekorInclusionProof`, `rekorEntryBody`, check #8), which verify-core checks
offline, with whether the entry records this record's hash; and the log's time, its
signature over that time and the entry's position in the whole log
(`rekorIntegratedTime`, `rekorSignedEntryTimestamp`, `rekorLogIndex`). The log's time is
used only when all three are given, the entry is confirmed and the signature verifies.
Otherwise stderr says that it is not used, and nothing is refused for it. `verify` does
not pass the log entry id (`rekorEntryId`) to verify-core, since verify-core would
fetch that entry from the log and `verify` makes no network request. It prints
`not checked offline: the log's copy of entry <id>` instead, and in `--json`,
`checks.rekorVerified` is `null` and `checks.hasRekor` is `false`. It accepts
and does not read `signerIdentity`, `trustRegistryUrlLegacy`,
`evidenceProtocolVersion`, or a carried attestation's `hasTimestamp` and `hasRekor`. Each
is the host's statement, not signed, and none changes a reading or the output.

`verify` reads the view's `lifecycle` member when the view carries no `withdraws`,
`reinstates` or `supersedes` that names the record (specification §8.10.4). When that
member states a withdrawal (`withdrawnAt`), it gives the status, with
`lifecycle.source` `legacy-columns` in `--json`, and stderr says that no signature covers
the status. It refuses nothing, so the exit code does not change. A `lifecycle` that is
not an object, or whose `withdrawnAt`, `withdrawnReason`, `reinstatedAt` or
`reinstatedReason` is not a string, exits 2; `null` is read as absent.

The package comes inline, as `package`, or from
`--package`:

```sh
curl -sS 'https://<host>/<path of the record's commitment view>' > view.json
typedstandards verify --input view.json                          # the package inline
typedstandards verify --input view.json --package package.json   # the package's own file
```

**A trust registry carried in the file** (`trustRegistry`) can only refuse the record.
It is part of the file being checked, so it cannot vouch for a key: with a registry that
lists the key as active, every reading and the exit code are what they are without it.
`verify` says on stderr what the registry lists and what that does. It exits 1 when the
registry:

- does not list the signing key (check #5). This does not refuse a signer whose identifier
  is derived from the key (`did:key`), nor a pre-v0.1 record whose signature names no key id;
- lists the signing key as `revoked`, or with a status the specification does not define
  (check #5);
- lists the signing key as `deprecated`, and no proved time is earlier than `deprecatedAt`
  (check #5). A proved time is a verified timestamp's or the log's; the record's own
  `metadata.createdAt` is not one;
- records an identity for the signing key other than the record's `signer.identifier`
  (check #14).

An entry lists the signing key when both its `kid` and its `publicKey` are the signature's; when
the signature names no key id, the `publicKey` alone. Of several such entries the most
restrictive decides. A `trustRegistry` that is not a list of keys is not used. `verify` does
not fetch the registry that `trustRegistryUrl` names.

**One attestation on its own.** `--input` also takes one attestation, `{node, nodeId,
signature}`, as `withdraw` and `attest` print it. `verify` checks that the node is
unaltered and that its signature is valid. It does not have the record the attestation
is about, so it cannot check that record, and usually cannot tell whether the signer was
allowed to make the attestation. **`ok: true` then means only that nothing failed.** The
output says what was not checked, in `notChecked` and on stderr:

```json
{
  "ok": true,
  "nodeId": "<the attestation's nodeId>",
  "failures": [],
  "notChecked": [
    "the target record <targetNodeId>",
    "whether the signer was allowed to make this attestation"
  ]
}
```

The second line is absent only when the signer's rule can be settled without the record: a
`corroborates` or a `contradicts` whose signer is a `did:key`. To check the target and the
authorization of a lifecycle attestation, build a view that carries it and verify that.
`notChecked` is in the JSON for a lone attestation only; for a record or a view those lines
are on stderr. `--json` adds `checks`, verify-core's `checkAttestationNode` result.
`--package` and `--blob` do not apply to an attestation and exit 2.

**The exit rule.** `verify` exits 1 when any check reads **alarm**, and 0 otherwise. The
alarms are the results that reject a record in the specification (§9.1.1), read from
verify-core's `REJECTING_RESULTS`. The other tiers are typedstandards.org's verifier's
(`apps/web/src/lib/trust-signal.ts`), and a test in this package compares every tier with
the site's, table by table:

| Check | Alarm on | Site table (trust-signal.ts) |
|---|---|---|
| #1 envelope integrity | `altered` | `ENVELOPE_INTEGRITY_ALTERED` |
| #2 signature | a signature that does not verify, or a `signature`, `publicKey` or `algorithm` not in the form the specification gives. The status is the reason | `SIGNATURE_SIGNALS` |
| #4 content hash | `content_hash_mismatch` | `CONTENT_HASH_SIGNALS` |
| #5 key trust | `revoked`, `deprecated_invalid`, `unknown_status`, `unknown_key` | `KEY_TRUST_SIGNALS` |
| #6 key id | `signingKeyId_mismatch` | `SIGNING_KEY_ID_SIGNALS` |
| #7 timestamp | a token that does not verify for this package (a reason the site classes `fails`) | `TIMESTAMP_SIGNALS`, `TIMESTAMP_FAILURE_CLASS` |
| #8 transparency log | `failed`: a proof supplied in full that does not hold for this record. An incomplete proof, or a log entry with no proof, reads attention. The status is the reason | `REKOR_SIGNALS` |
| #9 referenced files | `invalid_ref`, `size_mismatch`, `hash_mismatch` | `BLOB_REF_REASON_SIGNALS` |
| #10 carried lifecycle nodes | one that names this record and is altered, or has a signature that does not verify | `LIFECYCLE_ATTESTATION_NODE_ID_SIGNALS`, `LIFECYCLE_ATTESTATION_SIGNATURE_SIGNALS` |
| #14 signer identity | `signer_identity_mismatch`, `key_derived_mismatch` | `SIGNER_IDENTITY_SIGNALS` |
| #15 capture method | `captureMethod_unknown`: a value that is not in the vocabulary of the record's Producer Profile. A profile that cannot be resolved, or a record with no capture method, does not fail | `CAPTURE_METHOD_VOCAB_SIGNALS` |

A file that is not UTF-8 or not JSON, that repeats a member name in an object, that holds a
surrogate code point without its pair, or that has no signature is refused with exit 2.

**Attention** readings print on stderr and do not fail. Examples: a signer whose key
no registry vouches for (`registry_unavailable`; `verify` runs offline), a
referenced file that was not supplied, and a log entry named with no inclusion proof.
A line that begins `not checked offline:` names something offline verification did
not check. For a record or a view, exit 0 means the record is intact and signed, and that no check
contradicts it. It does not mean a registry vouches for the key: that is
`checks.keyTrust` in `--json`. A withdrawn record still verifies; its status
is `lifecycle.status`.

## A host's declaration

A host states its own identity with a signed declaration and serves it at
`/.well-known/typed-host.json` on its own origin (specification §8.15.3). The file is
the declaration's commitment view with the package inline, and it names the host's
trust registry. An index that lists hosts reads it from there and from nowhere else.

1. Write the declaration's input, `host.json`:

   ```json
   {
     "hostIdentifier": "https://records.example.org",
     "displayName": "Example Records",
     "listIn": ["https://typedstandards.org"],
     "recordsList": "https://records.example.org/records.json",
     "signer": { "bindingTier": "organization", "identifier": "<the identifier your registry binds the key to>", "displayName": "Example Records" },
     "signingKeyId": "<the key's kid in your registry>"
   }
   ```

2. Sign it with a key that is active in the trust registry the host serves at
   `/.well-known/typed-publisher.json` on the same origin, then build and check the
   file:

   ```sh
   typedstandards declare --input host.json > declaration.json
   typedstandards view --signed declaration.json --visibility public \
     --trust-registry-url https://records.example.org/.well-known/typed-publisher.json > typed-host.json
   typedstandards verify --input typed-host.json
   ```

3. Serve `typed-host.json` at `https://records.example.org/.well-known/typed-host.json`.
   Keep `declaration.json`: a withdrawal is built from it.

To withdraw, sign an `attestation/withdraws/v1` of the declaration under the
declaration's own key, with its `signer`, and serve the file again with the withdrawal
carried in `lifecycleAttestations`:

```sh
typedstandards withdraw --input withdraw.json > withdrawal.json
typedstandards view --signed declaration.json --visibility public \
  --trust-registry-url https://records.example.org/.well-known/typed-publisher.json \
  --withdrawal withdrawal.json > typed-host.json
typedstandards verify --input typed-host.json --json   # lifecycle.status: "withdrawn"
```

`withdraw.json` names `targetNodeId`, the declaration's `envelopeHash`, a `reason`, and
the declaration's `signer`. A withdrawal signed by any other key does not change the
declaration's status (§8.10.1). To be listed again, sign a new declaration.

The CLI makes no network request, so a declaration it signs carries no timestamp and
no transparency-log entry; an index does not require either (§8.15.4 rule 5).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | verification failed: `sign`'s, `declare`'s, `withdraw`'s or `attest`'s own result, `view`'s input, or `verify`'s record or attestation |
| 2 | usage or input error |
| 3 | the signing seed's variable is missing or malformed |
| 4 | internal error |

## Use from CI

The job's secret store sets the variable for the one step that signs. For example,
in GitHub Actions:

```yaml
- name: Sign the notebook
  env:
    TYPEDSTANDARDS_SIGNING_SEED_B64: ${{ secrets.TYPEDSTANDARDS_SIGNING_SEED_B64 }}
  run: |
    npx --yes @typedstandards/cli@0.3.1 sign --input record.json --output-file analysis.ipynb > signed.json
    npx --yes @typedstandards/cli@0.3.1 view --signed signed.json --visibility public > bundle.json
    npx --yes @typedstandards/cli@0.3.1 verify --input bundle.json
```

A checked-in input template plus the file's bytes describe the record fully. Pin the
CLI's version, since a produce-core minor that changes an input rule reaches callers
as a CLI release.

## License

MIT
