// What `build` refuses in a manifest and its inputs, and the key a record's lifecycle
// is bound by.
//
// Fixture provenance: fixtures/core-satellite/input/ (its README.md), read in place,
// with one manifest field changed in memory. The records of the last two groups are
// signed here by `signNote` with fixed seeds; none is committed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildAttestationNode, signEnvelopeHash, type AttestationInput } from '@typedstandards/produce-core';
import { HostError, buildHost, verifyServed } from './index.ts';
import { INPUT, encodeJson, loadDir, signNote, text, type NoteSigner } from './harness.test.ts';

interface Manifest {
  origin: string;
  records: Array<{ name: string; signed: string; attestations: string[] }>;
}

const SEED_A = new Uint8Array(32).fill(1);
const SEED_B = new Uint8Array(32).fill(2);

const inputs = loadDir(INPUT);
const fixtureManifest = (): Manifest => JSON.parse(text(inputs.get('host.json'))) as Manifest;

const refusedWith = (message: RegExp) => (err: unknown): boolean => err instanceof HostError && message.test(err.message);

/** A manifest with a registry over records whose files are named for them. */
const manifestOf = (records: Array<{ name: string; attestations?: string[] }>) => ({
  origin: 'https://records.example.org',
  visibility: 'public',
  registry: {},
  index: {},
  records: records.map(({ name, attestations = [] }) => ({ name, signed: `${name}.json`, attestations, title: name })),
});

test('build refuses an http:// origin, and accepts the same manifest over https://', () => {
  const manifest = fixtureManifest();
  assert.equal(buildHost(manifest, inputs).index.host, `${manifest.origin}/`);
  const http = { ...manifest, origin: manifest.origin.replace(/^https:/, 'http:') };
  assert.throws(() => buildHost(http, inputs), refusedWith(/origin must be an https:\/\/ origin/));
});

test('build refuses a record name with a ".." segment, and accepts dots inside a segment', () => {
  const buildNamed = (name: string) => {
    const manifest = fixtureManifest();
    manifest.records[0].name = name;
    return buildHost(manifest, inputs);
  };
  assert.ok(buildNamed('v1..2/a.b').files.has('bundles/v1..2/a.b.bundle.json'));
  for (const name of ['..', '../x', '../../x', 'a/../b', 'a/..']) {
    assert.throws(() => buildNamed(name), refusedWith(/records\[0\]\.name must be .*no "\." or "\.\." segment/), name);
  }
});

test('build refuses an attestation filed under a record it does not target', () => {
  const manifest = fixtureManifest();
  const target = manifest.records.find((r) => r.attestations.length === 1)!;
  const other = manifest.records.find((r) => r.attestations.length === 0)!;
  assert.equal(buildHost(manifest, inputs).index.records.find((r) => r.name === target.name)?.status, 'withdrawn');

  const hashOf = (r: { signed: string }): string => (JSON.parse(text(inputs.get(r.signed))) as { envelopeHash: string }).envelopeHash;
  const [path] = target.attestations;
  target.attestations = [];
  other.attestations = [path];
  assert.throws(
    () => buildHost(manifest, inputs),
    (err: unknown) => err instanceof HostError && err.message === `record ${other.name}: ${path} targets ${hashOf(target)}, not this record (${hashOf(other)})`,
  );
});

test('build refuses, under a registry, a record that names the first record\'s signer and is signed with another key', () => {
  const signer = { bindingTier: 'pseudonymous', identifier: 'publisher-key-1', displayName: 'Test signer' };
  const build = (second: Uint8Array) =>
    buildHost(manifestOf([{ name: 'one' }, { name: 'two' }]), new Map([['one.json', encodeJson(signNote(1, SEED_A, signer))], ['two.json', encodeJson(signNote(2, second, signer))]]));
  assert.equal(build(SEED_A).registry?.keys.length, 1);
  assert.throws(() => build(SEED_B), refusedWith(/^record two: its signer or signing key differs from record one's/));
});

// records.ts, `lifecycleOf`: the record's own signing key binds its lifecycle, never
// the key of an attestation it carries. Neither identifier is a did:key, so the key
// comparison alone decides.
test('a record\'s lifecycle is bound by the record\'s own key, whichever attestation is listed first', async () => {
  const publisher: NoteSigner = { bindingTier: 'platform', identifier: 'platform:example-publisher', displayName: 'Example publisher' };
  const party: NoteSigner = { bindingTier: 'platform', identifier: 'platform:another-party', displayName: 'Another party' };
  const record = signNote(1, SEED_A, publisher, { type: 'content/analysis/v1', producerProfile: 'scripted-recomputation/test' });
  const withdrawal = (day: number, signer: NoteSigner, seed: Uint8Array) => {
    const { node, nodeId } = buildAttestationNode({
      type: 'attestation/withdraws/v1',
      packageId: `b0000000-0000-4000-8000-00000000000${day}`,
      createdAt: `2026-09-0${day}T00:00:00.000Z`,
      signingKeyId: signer.identifier,
      signer,
      targetNodeId: record.envelopeHash,
      reason: 'a stated reason',
    } as unknown as AttestationInput);
    return { node, nodeId, signature: signEnvelopeHash(nodeId, seed, signer.identifier) };
  };
  const statusWith = async (nodes: unknown[]) => {
    const attestations = nodes.map((_, i) => `node-${i}.json`);
    const files = new Map([['note.json', encodeJson(record)], ...nodes.map((n, i) => [attestations[i], encodeJson(n)] as const)]);
    const built = buildHost(manifestOf([{ name: 'note', attestations }]), files);
    const report = await verifyServed(built.files);
    assert.equal(report.ok, true, report.lines.join('\n'));
    return built.index.records[0].status;
  };
  assert.equal(await statusWith([withdrawal(2, publisher, SEED_B)]), 'active', 'the publisher named, under another key');
  assert.equal(await statusWith([withdrawal(2, party, SEED_B), withdrawal(3, publisher, SEED_A)]), 'withdrawn', 'another party\'s attestation first');
});

// verify.ts, `checkFailures`: check #15.
test('verify: a captureMethod outside the vocabulary of the record\'s Producer Profile fails the record', async () => {
  const publisher: NoteSigner = { bindingTier: 'platform', identifier: 'platform:example-publisher', displayName: 'Example publisher' };
  const verifyWith = (captureMethod: string, producerProfile = 'scripted-recomputation/test') => {
    const record = signNote(1, SEED_A, publisher, { type: 'content/analysis/v1', producerProfile, captureMethod });
    return verifyServed(buildHost(manifestOf([{ name: 'note' }]), new Map([['note.json', encodeJson(record)]])).files);
  };
  const failed = await verifyWith('typed-by-hand');
  assert.equal(failed.ok, false);
  assert.ok(failed.lines.some((l) => l.endsWith(' note: #15 captureMethodVocab captureMethod_unknown')), failed.lines.join('\n'));
  assert.equal((await verifyWith('script-run')).ok, true, 'a value of the vocabulary');
  assert.equal((await verifyWith('typed-by-hand', 'another-profile/test')).ok, true, 'a profile that does not resolve');
});
