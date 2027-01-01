// What `verify` reads a record's lifecycle status from, beside the attestations the
// bundle carries (typedstandards#226; specification §8.10.1, §8.10.4): the key document
// the host serves, and the view's `lifecycle` member. And `build` and `verify` give one
// status for what `build` writes.
//
// Fixture provenance: the member's cases edit a copy of fixtures/core-satellite/expected/,
// whose golden is verify-output.txt (see verify.test.ts). The other records are made here
// and signed with fixed seeds that sign nothing else; no fixture file is added.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { signEnvelopeHash } from '@typedstandards/produce-core';
import { computeEnvelopeHash, deriveKeyDerivedIdentifier } from '@typedstandards/verify-core';
import { INDEX_PATH, REGISTRY_PATH, buildHost, verifyServed, type HostIndex, type IndexRecord, type JsonObject, type VerifyReport } from './index.ts';
import { EXPECTED, FIXTURE, encodeJson, host, loadDir, signNote, text, withEdited, type NoteSigner } from './harness.test.ts';

type Served = Map<string, Uint8Array>;
type Status = Pick<IndexRecord, 'status' | 'withdrawn' | 'superseded'>;

/** The report's line for one record. */
const lineOf = (report: VerifyReport, name: string): string => report.lines.find((l) => l.endsWith(` ${name}`) || l.includes(` ${name}: `)) ?? '';

/** A copy of `served` whose index states `status` for the record `name`. */
const stating = (served: Served, name: string, status: Status): Served =>
  withEdited<HostIndex>(served, INDEX_PATH, (index) => {
    const rec = index.records.find((r) => r.name === name)!;
    delete rec.withdrawn;
    delete rec.superseded;
    Object.assign(rec, status);
  });

// --- The key document the host serves (§8.10.1, point 3) ---

const SEEDS = [51, 52].map((n) => new Uint8Array(32).fill(n));
const PUBLIC_KEYS = SEEDS.map((seed) => signEnvelopeHash('0'.repeat(64), seed, 'any').publicKey);
const PLATFORM: NoteSigner = { bindingTier: 'platform', identifier: 'platform:example-publisher', displayName: 'Example' };
const DID: NoteSigner = { bindingTier: 'pseudonymous', identifier: deriveKeyDerivedIdentifier(PUBLIC_KEYS[0]), displayName: 'Example' };
const SECOND_KID = 'example:second-key';
const AT = '2026-09-05T00:00:00.000Z';
const SUCCESSOR = 'ab'.repeat(32);

const WITHDRAWS = { type: 'attestation/withdraws/v1', reason: 'a stated reason' };
const SUPERSEDES = { type: 'attestation/supersedes/v1', successorNodeId: SUCCESSOR };
const REVISES = { type: 'attestation/revises/v1', successorNodeId: SUCCESSOR };
const BY_ATTESTATION: ReadonlyArray<[typeof WITHDRAWS | typeof SUPERSEDES, Status]> = [
  [WITHDRAWS, { status: 'withdrawn', withdrawn: { at: AT, reason: 'a stated reason' } }],
  [SUPERSEDES, { status: 'superseded', superseded: { at: AT, successorNodeId: SUCCESSOR } }],
];

/** What `attest` prints for an attestation on `targetNodeId`, signed with `SEEDS[key]`. */
function attest(targetNodeId: string, payload: JsonObject, key: number, signer: NoteSigner, kid?: string, createdAt = AT) {
  const node = { targetNodeId, signer, metadata: { createdAt }, ...payload };
  const nodeId = computeEnvelopeHash(node);
  const { kid: named, ...unnamed } = signEnvelopeHash(nodeId, SEEDS[key], kid ?? 'any');
  return { node, nodeId, signature: kid === undefined ? unnamed : { ...unnamed, kid: named } };
}

/** A host of one record, `note`, as `build` writes it from what `signer` signed with the first key. */
function builtHost(signer: NoteSigner, attestationsOn: (packageHash: string) => unknown[] = () => [], registry: object | null = {}): Served {
  const signed = signNote(1, SEEDS[0], signer, { type: 'content/analysis/v1' });
  const files = new Map([['note.json', encodeJson(signed)]]);
  const attestations = attestationsOn(signed.envelopeHash).map((a, i) => {
    files.set(`a${i}.json`, encodeJson(a));
    return `a${i}.json`;
  });
  const manifest = { origin: 'https://records.example.org', visibility: 'public', registry, index: {}, records: [{ name: 'note', signed: 'note.json', attestations, title: 'note' }] };
  return buildHost(manifest, files).files;
}

/** `served` with one more entry in the registry, where it is served and in the view. */
function withEntry(served: Served, entry: JsonObject): Served {
  const registry = JSON.parse(text(served.get(REGISTRY_PATH))) as { keys: JsonObject[] };
  registry.keys.push({ ...registry.keys[0], ...entry });
  const viewed = withEdited<JsonObject>(served, 'bundles/note.bundle.json', (b) => { b['trustRegistry'] = registry; });
  return viewed.set(REGISTRY_PATH, encodeJson(registry));
}

/** `verify` reads `status` for `note`: ok when the index states it, and failed when it states active. */
async function assertReads(served: Served, status: Status, what: string): Promise<void> {
  const ok = await verifyServed(stating(served, 'note', status));
  assert.equal(lineOf(ok, 'note'), `  ok    ${status.status.padEnd(10)} note`, what);
  assert.equal(ok.ok, true, what);
  if (status.status === 'active') return;
  const failed = await verifyServed(stating(served, 'note', { status: 'active' }));
  assert.equal(lineOf(failed, 'note'), `  FAIL  ${status.status.padEnd(10)} note: #10 the carried attestations give ${status.status}, the index says active`, what);
  assert.equal(failed.ok, false, what);
}

test('verify: an attestation by a second key counts when the served registry lists that key, active, under the record\'s signer', async () => {
  for (const [payload, status] of BY_ATTESTATION) {
    const served = builtHost(PLATFORM, (hash) => [attest(hash, payload, 1, PLATFORM, SECOND_KID)]);
    await assertReads(withEntry(served, { kid: SECOND_KID, publicKey: PUBLIC_KEYS[1] }), status, payload.type);
  }
});

test('verify: a second key the served registry does not list as the signer\'s active key does not count', async () => {
  const served = builtHost(PLATFORM, (hash) => [attest(hash, WITHDRAWS, 1, PLATFORM, SECOND_KID)]);
  const second = { kid: SECOND_KID, publicKey: PUBLIC_KEYS[1] };
  const registries: Array<[string, Served]> = [
    ['not listed', served],
    ['revoked', withEntry(served, { ...second, status: 'revoked', revokedAt: AT })],
    ['deprecated', withEntry(served, { ...second, status: 'deprecated', deprecatedAt: AT })],
    ['listed under another signer', withEntry(served, { ...second, signerIdentity: { ...PLATFORM, identifier: 'platform:another-publisher' } })],
  ];
  for (const [what, files] of registries) await assertReads(files, { status: 'active' }, what);
});

test('verify: a did:key attestation whose kid the served registry lists under another identity does not count', async () => {
  for (const [payload, status] of BY_ATTESTATION) {
    const served = builtHost(DID, (hash) => [attest(hash, payload, 0, DID, SECOND_KID)]);
    await assertReads(served, status, `${payload.type}: the registry does not list the kid`);
    const listed = withEntry(served, { kid: SECOND_KID, signerIdentity: { ...PLATFORM, identifier: 'platform:another-publisher' } });
    await assertReads(listed, { status: 'active' }, `${payload.type}: the registry lists it under another identity`);
  }
});

// --- The view's `lifecycle` member (§8.10.4) ---

const CORE = 'bundles/core.bundle.json';
const GOLDEN = readFileSync(join(FIXTURE, 'verify-output.txt'), 'utf8');
const MEMBER_WITHDRAWN = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'a stated reason' };
const MEMBER_REINSTATED = { ...MEMBER_WITHDRAWN, status: 'active', reinstatedAt: '2026-09-04T00:00:00.000Z', reinstatedReason: 'another reason' };
const INDEX_WITHDRAWN: Status = { status: 'withdrawn', withdrawn: { at: '2026-09-03T00:00:00.000Z', reason: 'a stated reason' } };

const OK_LINE = 'ok: the envelope hash and signature verify, no check reads alarm, the carried attestations give the status the index states, and the view matches its package and the served registry';
const OK_LINE_WITH_MEMBER =
  'ok: the envelope hash and signature verify, no check reads alarm, the carried attestations, or the view\'s lifecycle member where a record\'s line says so, give the status the index states, and the view matches its package and the served registry';
const HOST_STATEMENT = 'the status is the host\'s own statement, from the view\'s lifecycle member, which no signature covers';

/** The fixture's served files, with `lifecycle` in `core`'s view. `core` carries no attestation. */
const withMember = (lifecycle: unknown): Served => withEdited<JsonObject>(loadDir(EXPECTED), CORE, (b) => { b['lifecycle'] = lifecycle; });

/** The golden with other text for its `ok:` line, `core`'s line and, when given, the totals. */
function goldenWith(core: string, totals?: string): string {
  const edits: Array<[string, string]> = [[OK_LINE, OK_LINE_WITH_MEMBER], ['  ok    active     core', core]];
  if (totals !== undefined) edits.push(['active 37, withdrawn 15, superseded 0', totals]);
  const lines = GOLDEN.split('\n');
  for (const [from, to] of edits) {
    const at = lines.findIndex((l) => l === from || l.endsWith(from));
    assert.notEqual(at, -1, `the golden has the line ${from}`);
    lines[at] = lines[at].replace(from, () => to);
  }
  return lines.join('\n');
}

test('verify: a withdrawal the lifecycle member states is the status, and the output says whose statement it is', async () => {
  const report = await verifyServed(stating(withMember(MEMBER_WITHDRAWN), 'core', INDEX_WITHDRAWN));
  assert.equal(`${report.lines.join('\n')}\n`, goldenWith(`  ok    withdrawn  core: ${HOST_STATEMENT}`, 'active 36, withdrawn 16, superseded 0'));
  assert.equal(report.ok, true);
});

test('verify: a withdrawal the lifecycle member states with no reason needs no reason in the index', async () => {
  for (const member of [{ withdrawnAt: AT }, { withdrawnAt: AT, withdrawnReason: null }, { withdrawnAt: AT, withdrawnReason: '' }]) {
    const report = await verifyServed(stating(withMember(member), 'core', { status: 'withdrawn', withdrawn: { at: AT } }));
    assert.equal(lineOf(report, 'core'), `  ok    withdrawn  core: ${HOST_STATEMENT}`, JSON.stringify(member));
  }
});

test('verify (bin): a status from the lifecycle member is printed with its source, and exits 0', () => {
  const dir = mkdtempSync(join(tmpdir(), 'host-core-member-'));
  try {
    cpSync(EXPECTED, dir, { recursive: true });
    const served = stating(withMember(MEMBER_WITHDRAWN), 'core', INDEX_WITHDRAWN);
    for (const path of [CORE, INDEX_PATH]) writeFileSync(join(dir, path), served.get(path)!);
    const r = host(['verify', '--out', dir]);
    assert.equal(r.out, goldenWith(`  ok    withdrawn  core: ${HOST_STATEMENT}`, 'active 36, withdrawn 16, superseded 0'));
    assert.equal(r.code, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('verify: a reinstatement the lifecycle member states gives active, by the host\'s own statement', async () => {
  const report = await verifyServed(withMember(MEMBER_REINSTATED));
  assert.equal(`${report.lines.join('\n')}\n`, goldenWith(`  ok    active     core: ${HOST_STATEMENT}`));
  assert.equal(report.ok, true);
});

test('verify: the index must state what the lifecycle member gives, and the failure names the member', async () => {
  const differs = await verifyServed(withMember(MEMBER_WITHDRAWN));
  assert.equal(lineOf(differs, 'core'), `  FAIL  withdrawn  core: #10 the view's lifecycle member gives withdrawn, the index says active; ${HOST_STATEMENT}`);
  assert.equal(differs.ok, false);
  assert.equal(differs.totals.failed, 1);
  for (const [field, value] of [['at', '2001-01-01T00:00:00.000Z'], ['reason', 'another reason']]) {
    const report = await verifyServed(stating(withMember(MEMBER_WITHDRAWN), 'core', { status: 'withdrawn', withdrawn: { ...INDEX_WITHDRAWN.withdrawn!, [field]: value } }));
    assert.equal(lineOf(report, 'core'), `  FAIL  withdrawn  core: #10 the index's withdrawn fields differ from what the view's lifecycle member gives; ${HOST_STATEMENT}`);
    assert.equal(report.ok, false);
  }
});

test('verify: a lifecycle member that states no withdrawal changes no line: its own status is not read', async () => {
  const members = [null, {}, { status: 'active' }, { status: 'withdrawn' }, { status: 'superseded', supersededAt: AT, successorNodeId: SUCCESSOR }, { withdrawnAt: null, withdrawnReason: null, reinstatedAt: null, reinstatedReason: null }, { withdrawnAt: '' }, { reinstatedAt: AT }];
  for (const member of members) {
    const report = await verifyServed(withMember(member));
    assert.equal(`${report.lines.join('\n')}\n`, GOLDEN, JSON.stringify(member));
  }
});

test('verify: the lifecycle member is read beside an attestation that moves no status', async () => {
  const served = withEdited<JsonObject>(builtHost(DID, (hash) => [attest(hash, REVISES, 0, DID)]), 'bundles/note.bundle.json', (b) => { b['lifecycle'] = MEMBER_WITHDRAWN; });
  const report = await verifyServed(stating(served, 'note', INDEX_WITHDRAWN));
  assert.equal(lineOf(report, 'note'), `  ok    withdrawn  note: ${HOST_STATEMENT}`);
});

// §8.10.4: the member is read only when no `withdraws`, `reinstates` or `supersedes` that
// names the record is present, whether or not the one present moves the status.
test('verify: the lifecycle member is not read when the bundle holds an attestation of the three that names the record', async () => {
  const other: NoteSigner = { ...DID, identifier: deriveKeyDerivedIdentifier(PUBLIC_KEYS[1]) };
  const unsigned = (hash: string) => {
    const a = attest(hash, WITHDRAWS, 0, DID);
    return { ...a, signature: { ...a.signature, signature: '' } };
  };
  const cases: Array<[string, (hash: string) => unknown[]]> = [
    ['a withdraws by another signer', (hash) => [attest(hash, WITHDRAWS, 1, other)]],
    ['a withdraws under the signer\'s name by a key not bound to it', (hash) => [attest(hash, WITHDRAWS, 1, DID)]],
    ['a supersedes by another signer', (hash) => [attest(hash, SUPERSEDES, 1, other)]],
    ['a reinstates that names no withdrawal held', (hash) => [attest(hash, { type: 'attestation/reinstates/v1', priorWithdrawalNodeId: SUCCESSOR }, 0, DID)]],
    ['a withdraws that does not verify', (hash) => [unsigned(hash)]],
    ['the signer\'s own supersedes', (hash) => [attest(hash, SUPERSEDES, 0, DID)]],
  ];
  for (const [what, attestations] of cases) {
    const served = builtHost(DID, attestations);
    const without = await verifyServed(served);
    const report = await verifyServed(withEdited<JsonObject>(served, 'bundles/note.bundle.json', (b) => { b['lifecycle'] = MEMBER_WITHDRAWN; }));
    assert.deepEqual(report.lines, without.lines, what);
    assert.match(lineOf(report, 'note'), / (active|superseded) +note/, what);
  }
});

test('verify: a lifecycle member of another shape fails its record by name, with or without attestations', async () => {
  const cases: Array<[unknown, string]> = [
    ...['withdrawn', 5, true, []].map((member): [unknown, string] => [member, 'lifecycle must be an object or null']),
    ...['withdrawnAt', 'withdrawnReason', 'reinstatedAt', 'reinstatedReason'].flatMap((field) =>
      [5, {}, [], false].map((value): [unknown, string] => [{ ...MEMBER_REINSTATED, [field]: value }, `lifecycle.${field} must be a string or null`])),
  ];
  const carrying = builtHost(DID, (hash) => [attest(hash, WITHDRAWS, 0, DID)]);
  for (const [member, message] of cases) {
    const report = await verifyServed(withMember(member));
    assert.equal(lineOf(report, 'core'), `  FAIL  active     core: ${message}`);
    assert.equal(report.totals.failed, 1);
    const other = await verifyServed(withEdited<JsonObject>(carrying, 'bundles/note.bundle.json', (b) => { b['lifecycle'] = member; }));
    assert.equal(lineOf(other, 'note'), `  FAIL  withdrawn  note: ${message}`);
  }
});

// --- `build` and `verify` ---

test('build and verify give one status, and build writes no lifecycle member', async () => {
  const chains: Array<[string, (hash: string, signer: NoteSigner, kid?: string) => unknown[], string]> = [
    ['none', () => [], 'active'],
    ['withdrawn', (hash, signer, kid) => [attest(hash, WITHDRAWS, 0, signer, kid)], 'withdrawn'],
    ['superseded', (hash, signer, kid) => [attest(hash, SUPERSEDES, 0, signer, kid)], 'superseded'],
    ['revised', (hash, signer, kid) => [attest(hash, REVISES, 0, signer, kid)], 'active'],
    ['reinstated', (hash, signer, kid) => {
      const first = attest(hash, WITHDRAWS, 0, signer, kid);
      return [first, attest(hash, { type: 'attestation/reinstates/v1', priorWithdrawalNodeId: first.nodeId }, 0, signer, kid, '2026-09-06T00:00:00.000Z')];
    }, 'active'],
    ['withdrawn by a second key', (hash, signer) => [attest(hash, WITHDRAWS, 1, signer, SECOND_KID)], 'active'],
  ];
  for (const [signer, registries] of [[PLATFORM, [{}]], [DID, [{}, null]]] as const) {
    for (const registry of registries) for (const kid of [undefined, signer.identifier, SECOND_KID]) for (const [what, attestations, status] of chains) {
      const at = `${signer.identifier}, ${registry ? 'a registry' : 'no registry'}, kid ${String(kid)}, ${what}`;
      const served = builtHost(signer, (hash) => attestations(hash, signer, kid), registry);
      const index = JSON.parse(text(served.get(INDEX_PATH))) as HostIndex;
      assert.equal(index.records[0].status, status, at);
      assert.ok(!('lifecycle' in (JSON.parse(text(served.get('bundles/note.bundle.json'))) as JsonObject)), at);
      const report = await verifyServed(served);
      assert.equal(lineOf(report, 'note'), `  ok    ${status.padEnd(10)} note`, at);
      assert.equal(report.ok, true, at);
    }
  }
});
