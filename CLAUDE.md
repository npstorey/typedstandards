# CLAUDE.md

Typed Standards monorepo: the spec site (`apps/web`, typedstandards.org), the
reference cores — `packages/verify-core` (the spec §9.2 verification suite) and
`packages/produce-core` (the I/O-free producer core) — `packages/cli`, the command
line over both, and `packages/host-core`, which builds and checks what a static host
serves. npm workspaces; Node ≥ 22, declared by the root and by every published package;
`npm ci` at the **repo root** installs everything.

## Build / test

Under a Node version manager, a non-interactive shell has no `node` on `PATH` — load
it first: `eval "$(fnm env)" && fnm use 22`, or your equivalent.

The CI gates below, in the order `.github/workflows/ci.yml` runs them. Workspace
consumers resolve verify-core's **built dist**, not its source, so it builds first.
No cell pins a pass total, which rises with every test added: `# fail 0` is the gate.
`scripts/claude-md-gate-list.test.mjs` fails on a pinned count, and on a list that
differs from ci.yml's steps in either direction or in order.

- `npm ci --ignore-scripts` — installs every workspace; the ci.yml header says why
  `--ignore-scripts` is defense-in-depth only.
- `npm run build:verify-core` — `tsc -p tsconfig.json`; silent on success.
- `npm run build` — all workspaces; the web build ends with its `Route (app)` table.
- `npm run test` — all workspaces; `# fail 0` for each.
- `npm run typecheck` — all workspaces; silent on success. Each core runs its build
  config (`--noEmit`) and then `tsconfig.test.json`, which carries the test files.
- `node --test scripts/type-check-universe.test.mjs` — `# fail 0`; needs the build
  above (its pack check reads each published `dist/`).
- `npm run lint --workspace @typedstandards/produce-core` — the purity config. There
  is **no root `npm run lint`**.
- `node --test scripts/check-dependency-budget.test.mjs` — `# fail 0`.
- `npm run check:budgets` — an `OK` line per budgeted package, then
  `Dependency-budget check passed.`
- `node --test scripts/engines-floor.test.mjs` — `# fail 0`; a published package's Node
  floor covers its locked runtime dependencies'.
- `node --test scripts/publish.test.mjs` — `# fail 0`; publishes nothing, reads no registry.
- `node --test scripts/published-packages-docs.test.mjs` — `# fail 0`; every published
  package is named in each list of them in the docs.
- `node --test scripts/claude-md-gate-list.test.mjs` — `# fail 0`.

Vercel, also required on `main`, builds `apps/web` alone: its `prebuild` and
`next build`, which type-checks every `**/*.ts` there, tests included. A web import
of a workspace package that `apps/web/package.json` does not declare, or `prebuild`
does not build, passes the gates above and fails only on Vercel (#83). Read the PR's
`Vercel` check; reproduce with
`find packages -maxdepth 2 -name dist -type d -exec rm -rf {} + && npm run build --workspace @typedstandards/web`.

## Purity discipline

Every published package (each workspace under `packages/`) stays browser-safe and
I/O-free in shipped `src/`; test files are exempt. A Node program's I/O
lives in one entry outside `src/` whose config the guard pins (#109).
Enumerated rules and enforcement: [`.claude/rules/purity.md`](.claude/rules/purity.md).
Don't weaken any of it — and a diff touching produce-core's ESLint config, a build
config's `types`, or the guard's `NODE_ENTRIES`, must say so.
<!-- each is one of the three checks (typecheck, lint, browser-safety.test.ts), so a quiet edit there retires the rule it enforces -->

## Secret hygiene

Never `cat`/`head`/`tail`/dump `.env*`, `auth.json`, `credentials*`, `*.pem`, `*.key`,
`~/.ssh`, `~/.aws`. Read only by key **name** (`grep`/`jq` a field, never a value) or a
command the tool exposes; never load-and-print a credentials file, even redacted.
<!-- civic-ai-tools#174: an ORCH session's redaction filter ran at the wrong nesting level and a live bearer token reached tool output; the rule lived in one repo's CLAUDE.md only -->

## Evidence protocol (gated sprint phases)

The convention set by the S1 (#32) and S2 (civic-ai-tools#116) gate records. Every
phase report (PR body + anchor-issue comment) carries:

- the phase **branch** and **diff stat**, with the blast zone stated explicitly;
- **full workspace test output** — all packages, not just the one touched;
- **purity-lint proof** (a clean lint run);
- **fixture provenance** — which source test or capture each fixture derives from;
  byte-equal assertions are the load-bearing checks;
- the **model** the phase ran on.

ORCH re-verifies evidence independently before merging; IMPL-reported numbers alone
don't pass a gate.

## Rollback tags

Bracket every phase merge: `rollback/pre-<sprint>-p<n>` at the pre-merge anchor,
`rollback/<sprint>-p<n>-merged` at the merge commit (the S2 form; S1 used a
`pre-…-merged` spelling). Pushed by the orchestrator, not by IMPL sessions.

## Push guard

A global pre-push guard scans the **added lines of every outgoing commit**, so a
fix-on-top commit cannot clear an earlier one — the flagged bytes have to be absent
from all pushed history. On a block: reshape the content, regenerate goldens from the
reference implementation, and rebuild the branch history. Never bypass, never tune the
guard's patterns unilaterally. Shapes: [`.claude/rules/fixtures.md`](.claude/rules/fixtures.md).

## Phrasing, merges, publishing

- Neutral phrasing everywhere: "a prospective adopter" — no stakeholder names, orgs,
  or cities. This repo is public and its history is permanent; scrub strategic context
  out of a task prompt before it reaches a file, a commit message, or an issue body.
- `git commit -s` on every commit; the `Signed-off-by:` email must match the commit
  author email exactly — a mismatch fails DCO, absence is not the only way to fail it.
- Work lands via PRs to `main` (protect-main ruleset); never push to `main`. Merging
  is the orchestrator's call on evidence-pass in gated sprints, the owner's otherwise.
  Dependabot's PRs pass the same gates as any PR and merge only on the seat's GO,
  never on the bot's green alone.
- `npm publish` is always an owner-only decision; a session ends at branch/PR (or
  merged-and-tagged in a sprint), never at published.
- The owner publishes with `node scripts/publish.mjs --merged <merge SHA>` (#113), from a
  detached worktree at the release PR's merge commit: `--dry-run` first, `--readback-only`
  after a publish the registry has not shown yet.
- CHANGELOGs are factual per-version records; a new export is a minor bump. Under 0.x
  `^0.13.0` excludes `0.14.0`, so at a minor every in-repo range naming the bumped
  package moves with it (`scripts/publish.mjs` stops on one left behind). Bump with
  `npm version minor --workspace <name> --no-git-tag-version --no-workspaces-update`
  (without the last flag npm installs registry copies at once), edit the ranges, then
  `npm install --package-lock-only --ignore-scripts` with npm 11 (npm 10 drops the lock's
  `libc` fields, so `grep -c '"libc"' package-lock.json` must print the same number before
  and after); each `@typedstandards/*` lock entry stays a link.
