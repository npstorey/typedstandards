// `verify` on a served record whose package names no signer (specification §8.10.1).
// `build` refuses such a record, and the index states a signer for every record, so the
// record fails: the index's signer is not the package's. Its line prints the lifecycle
// status the site gives: with a registry served, the one that key document gives, and
// without one, the record's own key decides.
//
// The records are verify-core's shared cases (packages/verify-core/src/no-signer-cases.test.ts),
// loaded at run time by path; no fixture file.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { HostError, INDEX_PATH, REGISTRY_PATH, buildHost, verifyServed } from './index.ts';
import { encodeJson, host } from './harness.test.ts';

type Json = Record<string, unknown>;
interface Case {
  id: string;
  record: { package: Json; packageHash: string; signature: Json };
  carried: Json;
  document: Json;
  status: string;
  declaredStatus: string;
}
const CASES = fileURLToPath(new URL('../../verify-core/src/no-signer-cases.test.ts', import.meta.url));
const { NO_SIGNER_CASES } = (await import(CASES)) as { NO_SIGNER_CASES: readonly Case[] };

const BUNDLE = 'bundles/note.bundle.json';
const SIGNER_FAILURE = 'the index\'s signer is not the package\'s';

/** A served directory of one record, `c`, for which the index states `status`; with
 *  `registry`, the host serves that key document and the view carries it. */
function servedOf(c: Case, status: string, registry?: Json): Map<string, Uint8Array> {
  const { package: pkg, packageHash, signature } = c.record;
  const type = pkg['type'];
  const createdAt = (pkg['metadata'] as Json)['createdAt'];
  const withdrawn = status === 'withdrawn' ? { withdrawn: { at: '2026-09-02T00:00:00.000Z', reason: 'a stated reason' } } : {};
  const host = 'https://records.example.org/';
  const trustRegistryUrl = registry ? { trustRegistryUrl: `${host}${REGISTRY_PATH}` } : {};
  const index = {
    version: 1,
    host,
    ...trustRegistryUrl,
    records: [{ name: 'note', bundle: BUNDLE, packageHash, createdAt, type, signer: 'platform:example-publisher', status, ...withdrawn }],
  };
  const bundle = { packageHash, visibility: 'public', type, captureMethod: null, signature, lifecycleAttestations: [c.carried], ...trustRegistryUrl, ...(registry ? { trustRegistry: registry } : {}), package: pkg };
  return new Map([[INDEX_PATH, encodeJson(index)], [BUNDLE, encodeJson(bundle)], ...(registry ? ([[REGISTRY_PATH, encodeJson(registry)]] as const) : [])]);
}

test('verify, a package that names no signer: the record fails, and its line prints the status §8.10.1 gives', async () => {
  const read: Record<string, string> = {};
  for (const c of NO_SIGNER_CASES) {
    const report = await verifyServed(servedOf(c, c.status));
    assert.equal(report.ok, false, c.id);
    assert.equal(report.totals.failed, 1, c.id);
    const line = report.lines.find((l) => l.includes(SIGNER_FAILURE));
    assert.ok(line, `${c.id}: ${report.lines.join('\n')}`);
    read[c.id] = /^ *FAIL +(\w+) /.exec(line)?.[1] ?? line;
    assert.doesNotMatch(line, /#10 the carried attestations give/, `${c.id}: the index states the status the attestation gives`);
  }
  assert.deepEqual(read, Object.fromEntries(NO_SIGNER_CASES.map((c) => [c.id, c.status])));
});

// The served registry is the key document a verifier fetches from the declared URL, so it
// gives the signer's identifier, and it can bind another key to that signer (case 5).
test('verify, a package that names no signer and a served registry: the status is the one that document gives', async () => {
  const read: Record<string, string> = {};
  for (const c of NO_SIGNER_CASES) {
    const report = await verifyServed(servedOf(c, c.status, c.document));
    assert.ok(report.lines.some((l) => l.includes(`${REGISTRY_PATH} validates`)), `${c.id}: ${report.lines.join('\n')}`);
    const line = report.lines.find((l) => l.includes(SIGNER_FAILURE)) ?? '';
    read[c.id] = /^ *FAIL +(\w+) /.exec(line)?.[1] ?? line;
  }
  assert.deepEqual(read, Object.fromEntries(NO_SIGNER_CASES.map((c) => [c.id, c.declaredStatus])));
  assert.ok(NO_SIGNER_CASES.some((c) => c.status !== c.declaredStatus), 'a case that reads otherwise with no registry served');
});

test('verify (bin), a package that names no signer: exit 1 whichever status the index states', () => {
  for (const status of ['active', 'withdrawn']) {
    const dir = mkdtempSync(join(tmpdir(), 'typedstandards-host-'));
    try {
      mkdirSync(join(dir, 'bundles'));
      for (const [path, bytes] of servedOf(NO_SIGNER_CASES[0], status)) writeFileSync(join(dir, path), bytes);
      const r = host(['verify', '--out', dir]);
      assert.equal(r.code, 1, r.err);
      assert.ok(r.out.includes(SIGNER_FAILURE), r.out);
      assert.match(r.out, /^ *FAIL +withdrawn /m);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('build refuses a package that names no signer', () => {
  const { package: pkg, packageHash, signature } = NO_SIGNER_CASES[0].record;
  const manifest = {
    origin: 'https://records.example.org',
    visibility: 'public',
    registry: null,
    index: {},
    records: [{ name: 'note', signed: 'note.json', attestations: [], title: 'note' }],
  };
  assert.throws(
    () => buildHost(manifest, new Map([['note.json', encodeJson({ package: pkg, envelopeHash: packageHash, signature })]])),
    (err: unknown) => err instanceof HostError && /has no signer\.identifier, which the index states/.test(err.message),
  );
});
