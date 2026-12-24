# Typed Standards

The home of [Typed Standards][ts] — the standard for verifiable, signed record
packages, its reference verification core, and the typedstandards.org site.

**Where the specification text lives:** the Typed Standards Specification is
maintained in the hub repo at
[`civic-ai-tools/docs/architecture/typed-standards-specification.md`](https://github.com/npstorey/civic-ai-tools/blob/main/docs/architecture/typed-standards-specification.md)
(v0.1 Working Draft, CC BY 4.0). This repo holds the reference
*implementations* of it and the site that serves it.

This is an npm-workspaces monorepo.

> **Repo status (as of the current `main`).** This monorepo now contains the
> published packages — [`@typedstandards/verify-core`](packages/verify-core),
> [`@typedstandards/produce-core`](packages/produce-core),
> [`@typedstandards/cli`](packages/cli) and
> [`@typedstandards/host-core`](packages/host-core) — **and** the
> typedstandards.org site at [`apps/web`](apps/web), which serves the
> client-side `/verify` verifier, `/roadmap`, and the host directory at
> `/.well-known/typed-host-directory.json`.

## The host directory

`/.well-known/typed-host-directory.json` is the public, CORS-open document the
verifier reads. It is served verbatim from one constant in
[`apps/web/src/lib/host-directory.ts`](apps/web/src/lib/host-directory.ts),
which is where the schema is specified in full.

```json
{
  "version": 1,
  "updated": "2026-06-16",
  "bareIdentifierHost": "https://civicaitools.org",
  "publishers": [
    {
      "registryOrigin": "https://civicaitools.org",
      "displayName": "Civic AI Tools",
      "profileUrl": "https://civicaitools.org"
    }
  ]
}
```

| field | meaning |
| --- | --- |
| `version` | Schema version of the document. |
| `updated` | ISO date the roster was last edited — editorial provenance, not a proof. |
| `bareIdentifierHost` | **Optional.** The origin a *bare identifier* — a package hash or slug, which carries no origin of its own — is resolved against. A declared editorial choice by whoever publishes the directory, not a property of any listed publisher. |
| `publishers[]` | The recognition roster: `registryOrigin` (the identity key — the origin of that publisher's trust registry), `displayName`, and an optional `profileUrl`. **Order carries no meaning.** |

Two properties the schema is meant to keep:

- **Additive.** A consumer that does not know a field ignores it, and the
  verifier's own parser drops fields it does not know rather than rejecting the
  document. `bareIdentifierHost` was added this way: a fork's roster or a copy
  cached before it existed still validates in full, just without a declared
  anchor, and consumers then fall back to their own.
- **Listing is not validation.** A roster entry grants only *recognition* —
  and only condition (a) of it; the "known publisher" badge additionally
  requires the signing key to be confirmed in that publisher's registry. An
  unlisted publisher's package verifies exactly the same, resolves through the
  same short links, and is expected rather than faulted.

### Verifier links

`/verify/<id>` resolves a bare identifier against `bareIdentifierHost`.
`/verify/<host>/<id>` resolves it against `https://<host>` instead, so every
publisher gets the same clean share link; the host segment is validated for
shape only, never for roster membership. Shapes a path segment cannot carry —
a non-https origin, an explicit port, an identifier containing `/` — use
`/verify?url=<encoded>`, which is also what the embeddable badge's `?url=`
form produces.

`/verify?hash=<id>&host=https://<host>` carries the same origin as an optional
query hint, for the case a frozen `?hash=` link shape cannot be changed into a
path. The hint is read with the same shape rules as the path segment — one
implementation, so the two forms cannot drift — and a hint that does not parse
is ignored, leaving the identifier on `bareIdentifierHost` exactly as a bare
`?hash=` link does. The badge builder emits it when a publisher origin is
given.

Which inputs carry a publisher origin, and which do not:

| input | resolved against |
| --- | --- |
| a `…/commitment` URL | itself |
| a publisher's `…/evidence/<id>…` URL | that URL's origin — the origin serving the page is the publisher |
| a **stored-package URL** (`…/<64-hex>.json`) | `bareIdentifierHost` — the origin is object storage, not a publisher, so the filename's package hash is treated as an origin-less identifier |
| a bare hash or slug | `bareIdentifierHost` |
| a bare hash or slug with `&host=https://<host>` | `https://<host>` — the optional origin hint, shape-validated like the path segment and ignored when it does not parse |

The verifier states which host answered whenever the input had no origin of
its own, and offers the roster to re-resolve it elsewhere in one click.

## Packages

| Package | Description |
| --- | --- |
| [`packages/verify-core`](packages/verify-core) | [`@typedstandards/verify-core`](https://www.npmjs.com/package/@typedstandards/verify-core) — the portable, browser-safe §9.2 verification core. Published to npm so every consumer (civicaitools.org server, typedstandards.org browser client) depends on one versioned source that cannot drift. |
| [`packages/produce-core`](packages/produce-core) | [`@typedstandards/produce-core`](https://www.npmjs.com/package/@typedstandards/produce-core) — the I/O-free **producer** core: envelope and attestation assembly (§8.1, §8.12), Ed25519ph signing (§8.3.1), RFC 3161 / Rekor proof codecs, and the §8.8.1 commitment view. Shares one canonicalization implementation with `verify-core`, so producer and verifier compute the same envelope hash by construction. |
| [`packages/cli`](packages/cli) | [`@typedstandards/cli`](https://www.npmjs.com/package/@typedstandards/cli) — the `typedstandards` command: signs, withdraws, attests to, builds a commitment view for and verifies records, through `produce-core` and `verify-core`. JSON in, JSON out; the signing seed comes from one environment variable. |
| [`packages/host-core`](packages/host-core) | [`@typedstandards/host-core`](https://www.npmjs.com/package/@typedstandards/host-core) — serve signed records from a static host: builds the bundles, the key registry and a versioned index from what the CLI's `sign` and `withdraw` print, checks and verifies what is served offline, prints verifier links and badge snippets, and applies a display policy. Holds no key. |

[`apps/web`](apps/web) is the typedstandards.org Next.js site, with its client-side
`/verify` verifier. It is not published to npm.

## Develop

```sh
npm install            # installs all workspaces
npm run build          # build every workspace that defines a build
npm test               # run every workspace's tests
```

Per-package:

```sh
npm run build --workspace @typedstandards/verify-core
npm run test  --workspace @typedstandards/verify-core
```

## Publishing

[`scripts/publish.mjs`](scripts/publish.mjs) publishes the packages above to the public
npm registry, in dependency order; a version already on npm is read back and not published
again. The owner runs it, logged in to npm, from a detached worktree at the release PR's
merge commit:

```sh
node scripts/publish.mjs --merged <sha> --dry-run        # first; publishes nothing
node scripts/publish.mjs --merged <sha>
node scripts/publish.mjs --merged <sha> --readback-only  # after a publish the registry has not shown yet
```

`<sha>` is the full 40-character merge commit. The script's header lists every check that
stops it. Do not run `npm publish` directly: it skips those checks.

## Contact routing

Every contact / express-interest entry point on typedstandards.org (landing
page and footer) reads one constant: `EXPRESS_INTEREST_URL` in
[`apps/web/src/lib/site-config.ts`](apps/web/src/lib/site-config.ts). When a
project inbox exists, changing that one constant re-routes every entry point —
no other edit needed.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) — getting started, the branch-and-PR
rule (main auto-deploys to production, so no direct pushes), and the DCO
sign-off requirement. This repo is one of four in the Civic AI Tools / Typed
Standards project; the
[hub CONTRIBUTING guide](https://github.com/npstorey/civic-ai-tools/blob/main/CONTRIBUTING.md)
maps all four and where to file what.

## License

MIT © Nathan Storey

[ts]: https://typedstandards.org
