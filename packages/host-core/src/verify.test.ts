// Acceptance 2 (typedstandards#125 G0 D4, D7 + D10): `verify` on the fixture's
// served directory prints one line per record and the totals, 52 ok, 37 active,
// 15 withdrawn and no fetch, exits 0, and prints exactly the committed golden.
//
// Fixture provenance: fixtures/core-satellite/expected/ (the example's served
// bundles and registry at b40c30f, byte for byte, and the expected index v1), and
// fixtures/core-satellite/verify-output.txt, written from expected/records.json's
// names and statuses in the specified format, before verify was implemented.
//
// The golden names no Node and no core version (the D7 + D10 constraint): CI's
// node-version floats, so a golden that named one would break on the next patch.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { verifyRecord } from '@typedstandards/verify-core';
import { HostError, INDEX_PATH, REGISTRY_PATH, buildHost, parseIndex, verifyServed, type HostIndex, type JsonObject, type RegistryDocument, type VerifyReport } from './index.ts';
import { EXPECTED, FIXTURE, INPUT, encodeJson, host, loadDir, text, withEdited } from './harness.test.ts';

const GOLDEN = readFileSync(join(FIXTURE, 'verify-output.txt'), 'utf8');

/**
 * Flip the low bit of one byte of `core`'s signed output, in a copy of the served
 * files: the first ASCII letter of the output string that is not part of an escape,
 * so the bundle stays JSON and only the signed bytes change.
 */
function withFlippedSignedByte(served: Map<string, Uint8Array>): Map<string, Uint8Array> {
  const path = 'bundles/core.bundle.json';
  const bytes = Buffer.from(served.get(path)!);
  let at = bytes.indexOf('"output": "') + '"output": "'.length;
  const letter = (b: number): boolean => (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
  while (!letter(bytes[at]) || bytes[at - 1] === 0x5c) at += 1;
  bytes[at] ^= 0x01;
  return new Map([...served, [path, new Uint8Array(bytes)]]);
}

test('verify (bin): the fixture prints the committed golden and exits 0', () => {
  const r = host(['verify', '--out', EXPECTED]);
  assert.equal(r.err, '');
  assert.equal(r.out, GOLDEN);
  assert.equal(r.code, 0);
});

test('verify: 52 ok, 37 active, 15 withdrawn, and no global or injected fetch', async () => {
  const report = await verifyServed(loadDir(EXPECTED));
  assert.deepEqual(report.totals, { records: 52, ok: 52, failed: 0, active: 37, withdrawn: 15, superseded: 0 });
  assert.deepEqual(report.fetch, { global: 0, injected: 0 });
  assert.equal(report.ok, true);
});

test('verify: the golden\'s first line names no Node or core version', () => {
  const first = GOLDEN.split('\n')[0];
  assert.doesNotMatch(first, /\d+\.\d+\.\d+/);
  assert.doesNotMatch(GOLDEN, /\bnode \d/);
});

test('verify: one flipped byte of a signed output fails that record and the run', async () => {
  const report = await verifyServed(withFlippedSignedByte(loadDir(EXPECTED)));
  assert.equal(report.ok, false);
  const line = report.lines.find((l) => l.endsWith(' core') || l.includes(' core: '));
  assert.ok(line, `no line for core in:\n${report.lines.join('\n')}`);
  assert.match(line, /^ {2}FAIL {2}active {5}core: .*#1 envelopeIntegrity altered/);
  assert.equal(report.totals.failed, 1);
  assert.equal(report.lines.at(-1), 'result: FAILED (records)');
});

test('verify (bin): one flipped byte of a signed output exits non-zero with a failing line', () => {
  const dir = mkdtempSync(join(tmpdir(), 'host-core-verify-'));
  try {
    cpSync(EXPECTED, dir, { recursive: true });
    const flipped = withFlippedSignedByte(loadDir(dir));
    writeFileSync(join(dir, 'bundles', 'core.bundle.json'), flipped.get('bundles/core.bundle.json')!);
    const r = host(['verify', '--out', dir]);
    assert.equal(r.code, 1);
    assert.match(r.out, /^ {2}FAIL {2}active {5}core: /m);
    assert.match(r.out, /\nresult: FAILED \(records\)\n$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('verify: a fetch through the injected fetcher is counted and fails the run', async () => {
  const report = await verifyServed(loadDir(EXPECTED), {
    verifyRecord: async (input, deps) => {
      await deps.fetch?.('https://example.invalid/counted').catch(() => undefined);
      return verifyRecord(input, deps);
    },
  });
  assert.equal(report.fetch.injected, 52);
  assert.equal(report.ok, false);
  assert.equal(report.lines.at(-2), 'network: global fetch calls 0; injected fetch calls 52');
  assert.equal(report.lines.at(-1), 'result: FAILED (network)');
});

test('verify: a global fetch is counted and fails the run, and the global fetch is restored', async () => {
  const before = globalThis.fetch;
  const report = await verifyServed(loadDir(EXPECTED), {
    verifyRecord: async (input, deps) => {
      await globalThis.fetch('https://example.invalid/counted').catch(() => undefined);
      return verifyRecord(input, deps);
    },
  });
  assert.equal(report.fetch.global, 52);
  assert.equal(report.ok, false);
  assert.equal(report.lines.at(-1), 'result: FAILED (network)');
  assert.equal(globalThis.fetch, before);
});

test('verify: an altered carried attestation fails its record', async () => {
  const served = loadDir(EXPECTED);
  const path = 'bundles/map/header.bundle.json';
  const altered = text(served.get(path)).replace('"reason": "Restated', '"reason": "Rewritten');
  const report = await verifyServed(new Map([...served, [path, new TextEncoder().encode(altered)]]));
  assert.equal(report.ok, false);
  const line = report.lines.find((l) => l.includes(' map/header'));
  assert.match(line ?? '', /^ {2}FAIL {2}active {5}map\/header: /);
});

// The rules of verify.ts's header, "A record is ok when", one test each. Every case
// edits a copy of the fixture's served files, or of its inputs before a build, so
// that the rule named is the only one the record does not meet.

const CORE = 'bundles/core.bundle.json';

/** The report's line for one record. */
const lineOf = (report: VerifyReport, name: string): string => report.lines.find((l) => l.endsWith(` ${name}`) || l.includes(` ${name}: `)) ?? '';

/** The run fails on one record, whose line is exactly `line`. */
function assertOneFailure(report: VerifyReport, name: string, line: string): void {
  assert.equal(lineOf(report, name), line);
  assert.equal(report.totals.failed, 1);
  assert.equal(report.ok, false);
  assert.equal(report.lines.at(-1), 'result: FAILED (records)');
}

/** The fixture's inputs with `map/header`'s withdrawal edited, built and then verified. */
async function verifyWithWithdrawal(edit: (carried: { nodeId: string; signature: Record<string, string> }) => void): Promise<VerifyReport> {
  const input = loadDir(INPUT);
  const manifest = JSON.parse(text(input.get('host.json'))) as { records: Array<{ name: string; attestations: string[] }> };
  const path = manifest.records.find((r) => r.name === 'map/header')!.attestations[0];
  return verifyServed(buildHost(manifest, withEdited(input, path, edit)).files);
}

test('verify: #2 must read true, so a well-formed signature over another record fails the record', async () => {
  const served = loadDir(EXPECTED);
  const other = JSON.parse(text(served.get('bundles/map/header.bundle.json'))) as { signature: Record<string, string> };
  const report = await verifyServed(
    withEdited<{ signature: Record<string, string> }>(served, CORE, (b) => {
      assert.equal(b.signature['publicKey'], other.signature['publicKey'], 'one key signed both');
      b.signature['signature'] = other.signature['signature'];
    }),
  );
  assertOneFailure(report, 'core', '  FAIL  active     core: #2 signatureValid false');
});

test('verify: under a served registry #5 must read active, so a registry that does not list the key fails every record', async () => {
  let served = loadDir(EXPECTED);
  const registry = JSON.parse(text(served.get(REGISTRY_PATH))) as RegistryDocument;
  registry.keys[0].kid = 'another-key';
  for (const path of served.keys()) {
    // Every bundle carries the served registry, so only #5 can fail.
    if (path.endsWith('.bundle.json')) served = withEdited<JsonObject>(served, path, (b) => { b['trustRegistry'] = registry; });
  }
  served.set(REGISTRY_PATH, encodeJson(registry));
  const report = await verifyServed(served);
  assert.equal(report.totals.failed, 52);
  assert.equal(report.ok, false);
  assert.match(lineOf(report, 'core'), /^ {2}FAIL {2}active {5}core: #5 keyTrust (?!active)\w+$/);
});

test('verify: a carried attestation must target the record that carries it', async () => {
  const served = loadDir(EXPECTED);
  const header = JSON.parse(text(served.get('bundles/map/header.bundle.json'))) as JsonObject;
  const report = await verifyServed(withEdited<JsonObject>(served, CORE, (b) => { b['lifecycleAttestations'] = header['lifecycleAttestations']; }));
  assertOneFailure(report, 'core', '  FAIL  active     core: #10 lifecycleAttestations[0] targets another record');
});

test('verify: a carried attestation\'s nodeId must be its node\'s hash, whatever its signature reads', async () => {
  const report = await verifyWithWithdrawal((carried) => { carried.nodeId = '0'.repeat(64); });
  assertOneFailure(report, 'map/header', '  FAIL  active     map/header: #10 lifecycleAttestations[0].nodeId does not match the node');
});

test('verify: a carried attestation must be signed, so an empty signature or publicKey fails its record', async () => {
  for (const field of ['signature', 'publicKey']) {
    const report = await verifyWithWithdrawal((carried) => { carried.signature[field] = ''; });
    assertOneFailure(report, 'map/header', '  FAIL  active     map/header: #10 lifecycleAttestations[0].signature false');
  }
});

test('verify: the index\'s withdrawn fields must be the signed attestation\'s, not only its status', async () => {
  for (const [field, value] of [['at', '2001-01-01T00:00:00.000Z'], ['reason', 'Another reason']] as const) {
    let name = '';
    const report = await verifyServed(
      withEdited<HostIndex>(loadDir(EXPECTED), INDEX_PATH, (index) => {
        const rec = index.records.find((r) => r.status === 'withdrawn')!;
        name = rec.name;
        rec.withdrawn = { ...rec.withdrawn!, [field]: value };
      }),
    );
    assertOneFailure(report, name, `  FAIL  withdrawn  ${name}: #10 the index's withdrawn fields differ from what the carried attestations give`);
  }
});

test('verify: the view\'s contentHash must be its package\'s, and be stated when the package states one', async () => {
  const edits: Array<(b: JsonObject) => void> = [(b) => { b['contentHash'] = { sha256: '0'.repeat(64) }; }, (b) => { delete b['contentHash']; }];
  for (const edit of edits) {
    const report = await verifyServed(withEdited(loadDir(EXPECTED), CORE, edit));
    assertOneFailure(report, 'core', "  FAIL  active     core: the view's contentHash differ from the package's");
  }
});

test('verify: a view must carry the served registry itself, not another one', async () => {
  const report = await verifyServed(withEdited<{ trustRegistry: RegistryDocument }>(loadDir(EXPECTED), CORE, (b) => { b.trustRegistry.keys[0].status = 'revoked'; }));
  assertOneFailure(report, 'core', '  FAIL  active     core: the view does not carry the served registry');
});

test('verify: the index\'s trustRegistryUrl must be this host\'s own registry path', async () => {
  const served = loadDir(EXPECTED);
  const { host: own, trustRegistryUrl } = JSON.parse(text(served.get(INDEX_PATH))) as HostIndex;
  assert.equal(trustRegistryUrl, `${own}${REGISTRY_PATH}`);
  // The index and every view name one URL, on another host and with the same path.
  const other = `https://other-host.example/${REGISTRY_PATH}`;
  const moved = new Map([...served].map(([path, bytes]) => [path, new TextEncoder().encode(text(bytes).replaceAll(`"trustRegistryUrl": "${trustRegistryUrl}"`, `"trustRegistryUrl": "${other}"`))] as const));
  const report = await verifyServed(moved);
  assert.ok(
    report.lines.includes(`registry: ${INDEX_PATH} names ${other}, not ${own}${REGISTRY_PATH}, so the served copy is not what a verifier fetches`),
    report.lines.slice(-4).join('\n'),
  );
  assert.equal(report.ok, false);
  assert.match(report.lines.at(-1) ?? '', /^result: FAILED \(.*registry.*\)$/);
});

test('verify: an index whose version is not 1 is refused, not read under v1\'s rules', async () => {
  const served = loadDir(EXPECTED);
  const index = JSON.parse(text(served.get(INDEX_PATH))) as JsonObject;
  const refused = (err: unknown): boolean => err instanceof HostError && /version must be 1/.test(err.message);
  assert.doesNotThrow(() => parseIndex(index));
  for (const version of [2, 0, '1', null]) {
    assert.throws(() => parseIndex({ ...index, version }), refused, `version ${JSON.stringify(version)}`);
  }
  await assert.rejects(verifyServed(withEdited<JsonObject>(served, INDEX_PATH, (i) => { i['version'] = 2; })), refused);
});

// Checks #7 and #8 read the proofs a view carries. The fixture's 52 views carry none,
// so each case below adds one to `core`'s view, which is not signed content. The log
// proof is another record's: apps/web/src/lib/__fixtures__/q15-255b8e.json (its README
// gives the capture), read by path at run time.

const CAPTURED = JSON.parse(readFileSync(new URL('../../../apps/web/src/lib/__fixtures__/q15-255b8e.json', import.meta.url), 'utf8')) as JsonObject;

const withProofs = (proofs: JsonObject): Promise<VerifyReport> =>
  verifyServed(withEdited<JsonObject>(loadDir(EXPECTED), CORE, (b) => { Object.assign(b, proofs); }));

test('verify: a carried timestamp that does not hold for its record fails it on #7', async () => {
  const report = await withProofs({ rfc3161Timestamp: 'AAAA' });
  assertOneFailure(report, 'core', '  FAIL  active     core: #7 rfc3161 failed (parse_error)');
  const other = await withProofs({ rfc3161Timestamp: CAPTURED['rfc3161Timestamp'] });
  assertOneFailure(other, 'core', '  FAIL  active     core: #7 rfc3161 failed (imprint_mismatch)');
  assert.deepEqual(other.fetch, { global: 0, injected: 0 });
});

test('verify: a carried log proof that does not hold for its record fails it on #8, with no fetch', async () => {
  const { rekorEntryId, rekorInclusionProof, rekorEntryBody } = CAPTURED;
  const report = await withProofs({ rekorEntryId, rekorInclusionProof, rekorEntryBody });
  assertOneFailure(report, 'core', '  FAIL  active     core: #8 rekorCheck failed (entry_not_this_record)');
  assert.deepEqual(report.fetch, { global: 0, injected: 0 });
});

test('verify: a proof that is absent, null, empty or incomplete fails nothing', async () => {
  for (const proofs of [
    { rfc3161Timestamp: null, rekorEntryId: null, rekorInclusionProof: null, rekorEntryBody: null },
    { rfc3161Timestamp: '', rekorInclusionProof: '', rekorEntryBody: '' },
    { rekorInclusionProof: '{}', rekorEntryBody: CAPTURED['rekorEntryBody'] },
    { rekorEntryId: CAPTURED['rekorEntryId'] },
  ]) {
    const report = await withProofs(proofs);
    assert.equal(report.ok, true, `${JSON.stringify(proofs).slice(0, 120)}: ${lineOf(report, 'core')}`);
    assert.deepEqual(report.fetch, { global: 0, injected: 0 });
  }
});

test('verify: a timestamp or a log entry body that is not a string fails its record by name', async () => {
  for (const field of ['rfc3161Timestamp', 'rekorEntryBody']) {
    for (const value of [5, {}, ['AAAA'], false]) {
      const report = await withProofs({ [field]: value });
      assertOneFailure(report, 'core', `  FAIL  active     core: ${field} must be a string or null`);
    }
  }
});

test('verify: each status §9.1.1 rejects fails its record, by verify-core\'s table', async () => {
  // `core`'s result with one status changed; #1, #2, #5 and #10 have stricter rules, above.
  const changes: Array<[object, string]> = [
    [{ contentHash: { status: 'content_hash_mismatch' } }, '#4 contentHash content_hash_mismatch'],
    [{ signingKeyIdConsistency: { status: 'signingKeyId_mismatch' } }, '#6 signingKeyIdConsistency signingKeyId_mismatch'],
    [{ rekorCheck: { status: 'failed', reason: 'root_mismatch' } }, '#8 rekorCheck failed (root_mismatch)'],
    [{ blobRefs: [{ field: 'output', ok: false, reason: 'size_mismatch' }] }, '#9 blobRefs.output size_mismatch'],
    [{ signerIdentity: { status: 'key_derived_mismatch' } }, '#14 signerIdentity key_derived_mismatch'],
    [{ captureMethodVocab: { status: 'captureMethod_unknown' } }, '#15 captureMethodVocab captureMethod_unknown'],
    [
      { captureMethodVocab: { status: 'captureMethod_unknown' }, keyTrust: { status: 'revoked', verified: false }, contentHash: { status: 'content_hash_mismatch' } },
      '#4 contentHash content_hash_mismatch; #5 keyTrust revoked; #15 captureMethodVocab captureMethod_unknown',
    ],
  ];
  const core = JSON.parse(text(loadDir(EXPECTED).get(CORE))) as { packageHash: string };
  for (const [change, line] of changes) {
    const report = await verifyServed(loadDir(EXPECTED), {
      verifyRecord: async (input, deps) => {
        const result = await verifyRecord(input, deps);
        return input.packageHash === core.packageHash ? ({ ...result, ...change } as typeof result) : result;
      },
    });
    assertOneFailure(report, 'core', `  FAIL  active     core: ${line}`);
  }
});
