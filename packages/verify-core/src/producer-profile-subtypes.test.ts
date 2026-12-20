// The subtype table (spec §8.1.1 and §8.6; hub ADR-0038 §3 and §5, ADR-0041):
// its rows, the consistency predicate over it, and the civicaitools-v1 and
// civicaitools-v2 bundle pins, each read against a committed local copy of the
// bundle and never the network.
//
// __fixtures__/civicaitools-v1-guidance-bundle.json is byte-identical to the
// hub's docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json at tree
// e70ca0968697c4e6c602243db33f2cbe2bd761a6 (revision 6; the merge commit
// a2278fb that tag v0.1.19-typed-standards-spec names).
//
// __fixtures__/civicaitools-v2-guidance-bundle.json is byte-identical to the
// hub's docs/profiles/ai-assisted-analysis/civicaitools-v2/bundle.json at tree
// 94d0dc4d80cd301242a6f49e28a035d5a700bd45 (revision 1; the merge commit
// 2ed92d6 that tag v0.1.20-typed-standards-spec names). The provenance of both
// copies is in __fixtures__/README.md.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  PRODUCER_PROFILE_SUBTYPES,
  PROFILE_CAPTURE_VOCAB,
  captureVocabForProfile,
  checkContentProfile,
  isContentProfileConsistent,
  sha256Hex,
} from './index.ts';

const BUNDLE_BYTES = readFileSync(new URL('./__fixtures__/civicaitools-v1-guidance-bundle.json', import.meta.url));
const ADR_0038_URL =
  'https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.19-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v1/bundle.json';
const ADR_0038_SHA256 = 'e1f6ddf5255f7cc9b172ac9077457df93624f37c2224b7a0a61d82fc0f128a19';

const V2 = 'ai-assisted-analysis/civicaitools-v2';
// Read when a test asks, so a missing copy fails the v2 pin tests alone.
const v2BundleBytes = (): Buffer =>
  readFileSync(new URL('./__fixtures__/civicaitools-v2-guidance-bundle.json', import.meta.url));
const ADR_0041_URL =
  'https://raw.githubusercontent.com/npstorey/civic-ai-tools/v0.1.20-typed-standards-spec/docs/profiles/ai-assisted-analysis/civicaitools-v2/bundle.json';
const ADR_0041_SHA256 = '3f4a3b7565c9724d10cb568676e3ae0ca4993b855716d5dce9b7d575230c493b';

test('the table has exactly the three rows spec §8.6 states, in its order', () => {
  assert.deepEqual(Object.keys(PRODUCER_PROFILE_SUBTYPES), [
    'ai-assisted-analysis/datHere',
    'ai-assisted-analysis/civicaitools-v1',
    V2,
  ]);
  assert.deepEqual(PRODUCER_PROFILE_SUBTYPES['ai-assisted-analysis/datHere'], { admits: ['datHere'] });
  assert.deepEqual(PRODUCER_PROFILE_SUBTYPES['ai-assisted-analysis/civicaitools-v1'], {
    admits: ['datHere', 'default'],
    bundle: { url: ADR_0038_URL, sha256: ADR_0038_SHA256 },
  });
  assert.deepEqual(PRODUCER_PROFILE_SUBTYPES[V2], {
    admits: ['datHere', 'default'],
    bundle: { url: ADR_0041_URL, sha256: ADR_0041_SHA256 },
  });
});

test('check #16: a civicaitools-v2 record reads ok under either content profile', () => {
  const v2Record = (contentProfile: string): Record<string, unknown> => ({
    metadata: { captureMethod: 'script-run', contentProfile },
    producerProfile: V2,
  });
  assert.deepEqual(checkContentProfile(v2Record('datHere')), {
    status: 'ok',
    contentProfile: 'datHere',
    producerProfile: V2,
  });
  assert.deepEqual(checkContentProfile(v2Record('default')), {
    status: 'ok',
    contentProfile: 'default',
    producerProfile: V2,
  });
});

test('the civicaitools-v2 pin: the local copy hashes to the row, and the row to ADR-0041 (revision 1)', () => {
  const row = PRODUCER_PROFILE_SUBTYPES[V2];
  assert.equal(row?.bundle?.url, ADR_0041_URL);
  assert.equal(row?.bundle?.sha256, ADR_0041_SHA256);
  assert.equal(sha256Hex(new Uint8Array(v2BundleBytes())), row?.bundle?.sha256);
});

test('the civicaitools-v2 local copy is revision 1: its SHA-256 is the pinned digest', () => {
  assert.equal(sha256Hex(new Uint8Array(v2BundleBytes())), ADR_0041_SHA256);
});

test('the civicaitools-v2 bundle names its subtype, its URL and the content profiles the row admits', () => {
  const bundle = JSON.parse(v2BundleBytes().toString('utf8')) as {
    subtype: string;
    revision: number;
    url: string;
    contentProfiles: { admits: string[] };
  };
  const row = PRODUCER_PROFILE_SUBTYPES[V2];
  assert.equal(bundle.subtype, V2);
  assert.equal(bundle.revision, 1);
  assert.equal(bundle.url, row?.bundle?.url);
  assert.deepEqual(bundle.contentProfiles.admits, [...(row?.admits ?? [])]);
});

test('the table cannot be changed by a caller', () => {
  assert.ok(Object.isFrozen(PRODUCER_PROFILE_SUBTYPES));
  for (const row of Object.values(PRODUCER_PROFILE_SUBTYPES)) {
    assert.ok(Object.isFrozen(row));
    assert.ok(Object.isFrozen(row.admits));
    if (row.bundle) assert.ok(Object.isFrozen(row.bundle));
  }
});

test('the civicaitools-v1 pin: the local copy hashes to the row, and the row to ADR-0038 (revision 6, amendment of 2026-12-08)', () => {
  const row = PRODUCER_PROFILE_SUBTYPES['ai-assisted-analysis/civicaitools-v1'];
  assert.equal(row.bundle?.url, ADR_0038_URL);
  assert.equal(row.bundle?.sha256, ADR_0038_SHA256);
  assert.equal(sha256Hex(new Uint8Array(BUNDLE_BYTES)), row.bundle?.sha256);
});

test('the civicaitools-v1 local copy is revision 6: its SHA-256 is the pinned digest', () => {
  assert.equal(sha256Hex(new Uint8Array(BUNDLE_BYTES)), ADR_0038_SHA256);
});

test('the civicaitools-v1 bundle names its subtype, its URL and the content profiles the row admits', () => {
  const bundle = JSON.parse(BUNDLE_BYTES.toString('utf8')) as {
    subtype: string;
    url: string;
    contentProfiles: { admits: string[] };
  };
  const row = PRODUCER_PROFILE_SUBTYPES['ai-assisted-analysis/civicaitools-v1'];
  assert.equal(bundle.subtype, 'ai-assisted-analysis/civicaitools-v1');
  assert.equal(bundle.url, row.bundle?.url);
  assert.deepEqual(bundle.contentProfiles.admits, [...row.admits]);
});

test('isContentProfileConsistent: a row admits exactly what it lists', () => {
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/datHere', 'datHere'), true);
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/datHere', 'default'), false);
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/civicaitools-v1', 'datHere'), true);
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/civicaitools-v1', 'default'), true);
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/civicaitools-v1', 'adopter-profile'), false);
  assert.equal(isContentProfileConsistent(V2, 'datHere'), true);
  assert.equal(isContentProfileConsistent(V2, 'default'), true);
  assert.equal(isContentProfileConsistent(V2, 'adopter-profile'), false);
});

test('isContentProfileConsistent: a subtype with no row reads by its prefix, as before', () => {
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/datHere-x', 'datHere'), true);
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/datHere-x', 'default'), false);
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/civicaitools-default', 'default'), true);
  assert.equal(isContentProfileConsistent('ai-assisted-analysis/civicaitools-default', 'datHere'), false);
  assert.equal(isContentProfileConsistent('scripted-recomputation/eval-run', 'default'), true);
  assert.equal(isContentProfileConsistent('scripted-recomputation/eval-run', 'datHere'), false);
  // Only the table's own keys are rows: an inherited property name is no row.
  assert.equal(isContentProfileConsistent('constructor', 'default'), true);
  assert.equal(isContentProfileConsistent('constructor', 'datHere'), false);
});

test('check #15 is unchanged: the profile-type table and the vocabulary lookup read as before', () => {
  assert.deepEqual(Object.keys(PROFILE_CAPTURE_VOCAB), ['ai-assisted-analysis', 'scripted-recomputation']);
  // The subtype row does not change the capture vocabulary (spec §8.6).
  assert.deepEqual(
    captureVocabForProfile('ai-assisted-analysis/civicaitools-v1', 'default'),
    PROFILE_CAPTURE_VOCAB['ai-assisted-analysis'],
  );
  assert.deepEqual(
    captureVocabForProfile('ai-assisted-analysis/civicaitools-v1', 'datHere'),
    captureVocabForProfile('ai-assisted-analysis/datHere', 'datHere'),
  );
});
