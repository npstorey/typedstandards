// Which hash chain a package is on, and which digest decides (spec §8.1.1, §8.2, §9.2
// check #4); the bytes hashed under dathere-ag-jupyter/v1 (§8.2); and which nodes must
// state metadata.captureMethod (§8.6). Synthetic packages, built and signed here.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import {
  computeContentHashSha256,
  computeEnvelopeHash,
  deriveKeyDerivedIdentifier,
  jcs,
  verifyRecord,
  DATHERE_AG_JUPYTER_CANONICALIZATION,
  LEGACY_JSON_CANONICALIZATION,
  type VerifyResult,
} from './index.ts';

const SEED = Uint8Array.from({ length: 32 }, (_u, i) => (i * 17 + 9) & 0xff);
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');
const PUBLIC_KEY = b64(Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, ...ed25519.getPublicKey(SEED)]));
const SIGNER = { bindingTier: 'pseudonymous', identifier: deriveKeyDerivedIdentifier(PUBLIC_KEY), displayName: 'Example signer' };
const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');

type Json = Record<string, unknown>;

/** Members out of RFC 8785 order, so the two chains give two hashes. */
const base = (extra: Json = {}): Json => ({
  type: 'content/analysis/v1',
  metadata: { schemaVersion: '0.1.0', createdAt: '2026-06-02T00:00:00.000Z', captureMethod: 'chat-flow-stream' },
  signer: SIGNER,
  output: 'An answer.',
  contentCanonicalization: LEGACY_JSON_CANONICALIZATION,
  ...extra,
});

/** Check a package signed over `hash`, by default the hash of its RFC 8785 form. */
function check(pkg: Json, hash = sha256(jcs(pkg))): Promise<VerifyResult> {
  const signature = { signature: b64(ed25519ph.sign(new TextEncoder().encode(hash), SEED)), publicKey: PUBLIC_KEY, algorithm: 'Ed25519ph', kid: SIGNER.identifier };
  return verifyRecord({ package: pkg, packageHash: hash, signature }, { registry: undefined });
}
const read = (r: VerifyResult) => [r.envelopeIntegrity.status, r.signatureValid, r.contentHash?.status];

test('a contentHash that is an object selects the RFC 8785 chain, whatever it holds', async () => {
  const digest = computeContentHashSha256(base(), LEGACY_JSON_CANONICALIZATION);
  const cases: Array<[string, unknown, string]> = [
    ['the right sha256', { sha256: digest }, 'ok'],
    ['the right sha256 beside a wrong blake3', { sha256: digest, blake3: '0'.repeat(64) }, 'ok'],
    ['the right sha256 beside a member that is not a string', { sha256: digest, note: null }, 'ok'],
    ['an empty object', {}, 'contentHash_no_supported_algorithm'],
    ['no sha256', { blake3: '0'.repeat(64) }, 'contentHash_no_supported_algorithm'],
    ['another spelling of the name', { SHA256: digest }, 'contentHash_no_supported_algorithm'],
    ['another sha256', { sha256: '0'.repeat(64) }, 'content_hash_mismatch'],
    ['the right digest in upper case', { sha256: digest.toUpperCase() }, 'content_hash_mismatch'],
    ['a sha256 that is a number', { sha256: 5 }, 'content_hash_mismatch'],
    ['a sha256 that is null', { sha256: null }, 'content_hash_mismatch'],
  ];
  for (const [what, contentHash, status] of cases) {
    assert.deepEqual(read(await check(base({ contentHash }))), ['verified', true, status], what);
  }
});

test('a package with no contentHash, or one that is not an object, is on the pre-v0.1 chain', async () => {
  for (const extra of [{}, { contentHash: '0'.repeat(64) }, { contentHash: [] }, { contentHash: null }]) {
    const pkg = base(extra);
    const legacy = sha256(JSON.stringify(pkg));
    assert.notEqual(legacy, sha256(jcs(pkg)), 'PREMISE: the two chains differ');
    assert.equal(computeEnvelopeHash(pkg), legacy);
    assert.deepEqual(read(await check(pkg, legacy)), ['verified', true, 'legacy_relabeled'], JSON.stringify(extra));
  }
});

const NOTEBOOK = {
  provenance: { source: 'an example' },
  format: 'ipynb',
  notebook: { nbformat: 4, nbformat_minor: 5, metadata: {}, cells: [{ id: 'a1', cell_type: 'markdown', metadata: {}, source: ['# A title'] }] },
};

test('dathere-ag-jupyter/v1 hashes the RFC 8785 form of the whole notebook extension value', async () => {
  const pkg = (value: unknown, sha: string) =>
    base({ contentCanonicalization: DATHERE_AG_JUPYTER_CANONICALIZATION, extensions: { 'org.civicaitools.notebook': value, 'example.other': 1 }, contentHash: { sha256: sha } });
  const whole = sha256(jcs(NOTEBOOK));
  assert.equal((await check(pkg(NOTEBOOK, whole))).contentHash?.status, 'ok');

  const { provenance: _p, ...noProvenance } = NOTEBOOK;
  const { format: _f, ...noFormat } = NOTEBOOK;
  const others: Array<[string, string]> = [
    ['without provenance', sha256(jcs(noProvenance))],
    ['without format', sha256(jcs(noFormat))],
    ['the notebook alone', sha256(jcs(NOTEBOOK.notebook))],
    ['insertion order', sha256(JSON.stringify(NOTEBOOK))],
    ['the extensions object', sha256(jcs({ 'org.civicaitools.notebook': NOTEBOOK, 'example.other': 1 }))],
  ];
  for (const [what, sha] of others) assert.equal((await check(pkg(NOTEBOOK, sha))).contentHash?.status, 'content_hash_mismatch', what);

  const [cell] = NOTEBOOK.notebook.cells;
  const renamed = { ...NOTEBOOK, notebook: { ...NOTEBOOK.notebook, cells: [{ ...cell, id: 'a2' }] } };
  assert.equal((await check(pkg(renamed, whole))).contentHash?.status, 'content_hash_mismatch', 'another cell id');
});

test('dathere-ag-jupyter/v1 over a BlobRef hashes the BlobRef object, and a package with no notebook is a mismatch', async () => {
  const blobRef = { ref: `sha256:${'a'.repeat(64)}`, url: 'https://files.example/notebook.ipynb', size: 12, contentType: 'application/x-ipynb+json' };
  const rule = { contentCanonicalization: DATHERE_AG_JUPYTER_CANONICALIZATION };
  const held = base({ ...rule, extensions: { 'org.civicaitools.notebook': blobRef }, contentHash: { sha256: sha256(jcs(blobRef)) } });
  assert.equal((await check(held)).contentHash?.status, 'ok');
  for (const extensions of [undefined, {}, { 'example.other': 1 }]) {
    const pkg = base({ ...rule, ...(extensions ? { extensions } : {}), contentHash: { sha256: sha256(jcs(NOTEBOOK)) } });
    assert.equal((await check(pkg)).contentHash?.status, 'content_hash_mismatch', JSON.stringify(extensions));
  }
});

test('a node with no metadata.captureMethod is reported; one that states it is held to its profile\'s vocabulary', async () => {
  const read15 = async (type: string | undefined, captureMethod?: string) => {
    const pkg = base({ metadata: { schemaVersion: '0.1.0', createdAt: '2026-06-02T00:00:00.000Z', ...(captureMethod ? { captureMethod } : {}) } });
    if (type) pkg['type'] = type;
    else delete pkg['type'];
    return (await check(pkg, computeEnvelopeHash(pkg))).captureMethodVocab?.status;
  };
  for (const type of ['content/analysis/v1', 'content/layout/v1', 'content/host/v1', undefined]) {
    assert.equal(await read15(type), 'no_capture_method', String(type));
    assert.equal(await read15(type, 'chat-flow-stream'), 'ok', String(type));
    assert.equal(await read15(type, 'another-word'), 'captureMethod_unknown', String(type));
  }
});
