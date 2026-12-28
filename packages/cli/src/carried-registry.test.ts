// `verify` follows checks #14 and #15 (spec §9.2, §8.3.3). A trust registry carried in
// the file is read only to refuse a record: a key it does not list, a key it lists as
// revoked or with a status §8.3.3 does not define, a key it lists as deprecated when no
// proved time is earlier than the deprecation, or an identity other than the one the
// record claims. It never vouches for a key, and stderr says so. A capture method outside its profile's vocabulary is refused.
//
// Every record is signed in the test under the public RFC 8032 test seed and the
// harness's fixed clock (2026-09-26T12:00:00.000Z), so each run signs the same bytes.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { signEnvelopeHash } from '@typedstandards/produce-core';
import { recomputePackageHash } from '@typedstandards/verify-core';
import { readCarriedRegistry } from './carried-registry.ts';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { RFC8032_TEST_1, RFC8032_TEST_1_B64, SEED_VARIABLE, fileInput, memoryIo } from './harness.test.ts';

type Json = Record<string, unknown>;
interface Signed {
  package: Json & { metadata: Json; signer: { identifier: string } };
  envelopeHash: string;
  signature: { signature: string; publicKey: string; kid: string };
}

const CREATED_AT = '2026-09-26T12:00:00.000Z';
const KID = 'example:records-2026';
const IDENTITY = 'platform:example-records';

/** A record signed by a did:key signer, or by a signer a registry names. */
async function signed(signer: 'did:key' | 'registry', extra: Json = {}): Promise<Signed> {
  const input = fileInput({
    ...(signer === 'registry' ? { signer: { bindingTier: 'platform', identifier: IDENTITY, displayName: 'Example records' }, signingKeyId: KID } : {}),
    ...extra,
  });
  const io = memoryIo({ 'in.json': JSON.stringify(input), 'f.txt': 'A signed file.\n' }, { [SEED_VARIABLE]: RFC8032_TEST_1_B64 });
  assert.equal(await run(['sign', '--input', 'in.json', '--output-file', 'f.txt'], io), EXIT.ok, io.err.join(''));
  return JSON.parse(io.out.join('')) as Signed;
}

/** A registry entry for the record's own key and identity, with changes. */
const entry = (record: Signed, change: Json = {}): Json => ({
  kid: record.signature.kid,
  publicKey: record.signature.publicKey,
  status: 'active',
  activatedAt: '2026-01-01T00:00:00.000Z',
  deprecatedAt: null,
  revokedAt: null,
  signerIdentity: { bindingTier: 'platform', identifier: record.package.signer.identifier, displayName: 'Example' },
  ...change,
});

/** `verify --json` of the record's view, carrying `trustRegistry` when given. */
async function verifyWith(record: Signed, trustRegistry?: unknown) {
  const view = {
    protocolVersion: '0.1.0',
    packageHash: record.envelopeHash,
    signature: record.signature,
    package: record.package,
    ...(trustRegistry !== undefined ? { trustRegistry } : {}),
  };
  const io = memoryIo({ 'view.json': JSON.stringify(view) });
  const code = await run(['verify', '--input', 'view.json', '--json'], io);
  const out = io.out.join('');
  const document = (out ? JSON.parse(out) : {}) as { ok: boolean; failures: Array<{ check: string; status: string }>; checks: Json & { keyTrust: Json; signerIdentity: Json } };
  return { code, out, err: io.err.join(''), document, failures: document.failures?.map((f) => `${f.check} ${f.status}`) };
}

/** The record is not refused, and the registry changed nothing `verify` prints as JSON. */
async function assertUnchanged(record: Signed, registry: unknown, says: RegExp): Promise<void> {
  const bare = await verifyWith(record);
  const carried = await verifyWith(record, registry);
  assert.equal(carried.code, EXIT.ok, carried.err);
  assert.equal(carried.out, bare.out);
  assert.match(carried.err, says);
}

/** The record is refused for this one reason, and stderr says why. */
async function assertRefused(record: Signed, registry: unknown, failure: string, says: RegExp): Promise<void> {
  const r = await verifyWith(record, registry);
  assert.equal(r.code, EXIT.verificationFailed, r.err);
  assert.deepEqual(r.failures, [failure]);
  assert.match(r.err, says);
}

/** A key the registry does not list: refused, unless the identifier is derived from it. */
async function assertUnlisted(signer: 'did:key' | 'registry', record: Signed, registry: unknown): Promise<void> {
  if (signer === 'did:key') await assertUnchanged(record, registry, /the trust registry in the file does not list the signing key$/m);
  else await assertRefused(record, registry, '#5 unknown_key', /does not list the signing key, so the record is refused/);
}

// RFC 8032 §7.1 TEST 2's published public key, as the envelope's base64 SPKI.
const OTHER_KEY = Buffer.concat([
  Buffer.from('302a300506032b6570032100', 'hex'),
  Buffer.from('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', 'hex'),
]).toString('base64');

for (const signer of ['did:key', 'registry'] as const) {
  test(`${signer} signer: a key the carried registry lists as revoked is refused, exit 1`, async () => {
    const record = await signed(signer);
    const r = await verifyWith(record, { keys: [entry(record, { status: 'revoked', revokedAt: '2026-10-01T00:00:00.000Z' })] });
    assert.equal(r.code, EXIT.verificationFailed, r.err);
    assert.equal(r.document.ok, false);
    assert.deepEqual(r.failures, ['#5 revoked']);
    assert.equal(r.document.checks.keyTrust['status'], 'revoked');
    assert.match(r.err, /the trust registry in the file lists the signing key as revoked, so the record is refused/);
  });

  test(`${signer} signer: a key the carried registry lists as active earns nothing, and stderr says so`, async () => {
    const record = await signed(signer);
    const r = await verifyWith(record, { keys: [entry(record)] });
    const status = signer === 'did:key' ? 'self_certified' : 'registry_unavailable';
    assert.equal(r.document.checks.keyTrust['status'], status);
    assert.equal(r.document.checks.keyTrust['verified'], false);
    assert.notEqual(r.document.checks.signerIdentity['status'], 'ok');
    await assertUnchanged(record, { keys: [entry(record)] }, /lists the signing key as active\. A registry carried in the file cannot vouch for a key, so this adds nothing/);
  });

  test(`${signer} signer: a deprecated key is refused without a proved time, whatever creation time the record gives`, async () => {
    const record = await signed(signer);
    assert.equal(record.package.metadata['createdAt'], CREATED_AT);
    for (const deprecatedAt of ['2026-09-26T11:59:59.999Z', CREATED_AT, '2026-10-01T00:00:00.000Z']) {
      await assertRefused(
        record,
        { keys: [entry(record, { status: 'deprecated', deprecatedAt })] },
        '#5 deprecated_invalid',
        new RegExp(`deprecated since ${deprecatedAt}, and no proved time shows that the record was signed before that, so the record is refused`),
      );
    }
  });

  test(`${signer} signer: another identity for the signing key is refused, exit 1`, async () => {
    const record = await signed(signer);
    const other = { signerIdentity: { bindingTier: 'platform', identifier: 'platform:someone-else', displayName: 'Another' } };
    const r = await verifyWith(record, { keys: [entry(record, other)] });
    assert.equal(r.code, EXIT.verificationFailed, r.err);
    assert.deepEqual(r.failures, ['#14 signer_identity_mismatch']);
    assert.equal(r.document.checks.signerIdentity['registered'], 'platform:someone-else');
    assert.match(r.err, /records the identity "platform:someone-else" .* the record claims /);
  });

  test(`${signer} signer: a status the specification does not define is refused`, async () => {
    const record = await signed(signer);
    for (const status of ['Active', 'REVOKED', 'retired', '', 7, null]) {
      await assertRefused(record, { keys: [entry(record, { status })] }, '#5 unknown_status', /which the specification does not define, so the record is refused/);
    }
    const { status: _status, ...none } = entry(record);
    await assertRefused(record, { keys: [none] }, '#5 unknown_status', /gives the signing key no status, .* so the record is refused/);
  });

  test(`${signer} signer: a deprecation date that is missing or is not an RFC 3339 date-time refuses`, async () => {
    const record = await signed(signer);
    for (const deprecatedAt of [null, 'last week', 5, '2026-09-25T08:00:00', '2026-10-01']) {
      await assertRefused(record, { keys: [entry(record, { status: 'deprecated', deprecatedAt })] }, '#5 deprecated_invalid', /so the record is refused/);
    }
  });

  test(`${signer} signer: an entry with the key id and another public key does not list the signing key`, async () => {
    const record = await signed(signer);
    for (const status of ['active', 'deprecated', 'revoked']) {
      await assertUnlisted(signer, record, { keys: [entry(record, { publicKey: OTHER_KEY, status, deprecatedAt: '2026-01-02T00:00:00.000Z' })] });
    }
  });

  test(`${signer} signer: a registry that does not list the key refuses it, unless the identifier is derived from the key; one that cannot be read changes nothing`, async () => {
    const record = await signed(signer);
    await assertUnlisted(signer, record, { keys: [] });
    await assertUnlisted(signer, record, { keys: [entry(record, { kid: 'example:another' })] });
    for (const unreadable of [{ keys: 'none' }, {}, [], 'registry', { keys: [null] }, { keys: [{ kid: KID }] }]) {
      await assertUnchanged(record, unreadable, /the trust registry in the file is not a list of keys, so it is not used/);
    }
    // `null` is a view that carries none.
    assert.equal((await verifyWith(record, null)).err, (await verifyWith(record)).err);
  });

  test(`${signer} signer: every entry for the signing key is read, in any order`, async () => {
    const record = await signed(signer);
    const keys = [entry(record), entry(record, { status: 'revoked' })];
    for (const order of [keys, [...keys].reverse()]) {
      const r = await verifyWith(record, { keys: order });
      assert.equal(r.code, EXIT.verificationFailed, r.err);
      assert.deepEqual(r.failures, ['#5 revoked']);
    }
  });
}

test('check #14 compares the identity in the entry for the signing key, wherever it stands in the list', async () => {
  const other = { publicKey: OTHER_KEY, signerIdentity: { bindingTier: 'platform', identifier: 'platform:someone-else', displayName: 'Another' } };
  const registered = await signed('registry');
  // The key id with another key is not an entry for this one: check #5 refuses, not check #14.
  await assertUnlisted('registry', registered, { keys: [entry(registered, other)] });
  for (const keys of [[entry(registered, other), entry(registered)], [entry(registered), entry(registered, other)]]) {
    await assertUnchanged(registered, { keys }, /lists the signing key as active/);
  }
  const derived = await signed('did:key');
  await assertUnlisted('did:key', derived, { keys: [entry(derived, other)] });
});

test('a proved time from before the deprecation: the key is not refused, whatever creation time the record gives', async () => {
  const record = await signed('registry');
  const registry = { keys: [entry(record, { status: 'deprecated', deprecatedAt: '2026-09-26T11:00:00.000Z' })] };
  const at = (time: string) => readCarriedRegistry(registry, { package: record.package, signature: record.signature, signedBefore: Date.parse(time) });
  assert.equal(at('2026-09-26T10:00:00.000Z').keyTrust, undefined);
  assert.match(at('2026-09-26T10:00:00.000Z').notes.join(' '), /deprecated since 2026-09-26T11:00:00\.000Z, and the record was signed before that\. A registry carried in the file cannot vouch/);
  assert.equal(at('2026-09-26T11:00:00.000Z').keyTrust?.status, 'deprecated_invalid');
  assert.equal(at('2026-09-26T11:30:00.000Z').keyTrust?.status, 'deprecated_invalid');
});

test('an entry with no recorded identity is not compared with the record\'s signer', async () => {
  const record = await signed('registry');
  const { signerIdentity: _identity, ...bare } = entry(record);
  await assertUnchanged(record, { keys: [bare] }, /lists the signing key as active/);
});

for (const signer of ['did:key', 'registry'] as const) {
  test(`${signer} signer: a signature that names no key id is looked up by its key`, async () => {
    const record = await signed(signer);
    const { kid: _kid, ...signature } = record.signature;
    const noKid = { ...record, signature: signature as Signed['signature'] };
    const listed = (change: Json = {}) => ({ keys: [entry(record, { kid: 'example:any', ...change })] });
    await assertUnchanged(noKid, listed(), /lists the signing key as active/);
    await assertRefused(noKid, listed({ status: 'revoked' }), '#5 revoked', /lists the signing key as revoked/);
    await assertRefused(noKid, listed({ status: 'deprecated', deprecatedAt: '2026-10-01T00:00:00.000Z' }), '#5 deprecated_invalid', /no proved time shows/);
    await assertRefused(noKid, listed({ status: 'retired' }), '#5 unknown_status', /which the specification does not define/);
    await assertRefused(noKid, listed({ signerIdentity: { bindingTier: 'platform', identifier: 'platform:someone-else', displayName: 'Another' } }), '#14 signer_identity_mismatch', /records the identity "platform:someone-else"/);
    await assertUnlisted(signer, noKid, listed({ publicKey: OTHER_KEY }));
    const alone = (await verifyWith(noKid)).document.checks.keyTrust;
    assert.deepEqual(alone, { status: signer === 'did:key' ? 'self_certified' : 'registry_unavailable', verified: false }, 'with no registry the key is not checked');
  });
}

test('a record signed before v0.1 with no key id: a key that is not listed is not refused', async () => {
  const record = await signed('registry');
  const { kid: _kid, ...signature } = record.signature;
  const { contentHash: _contentHash, ...pkg } = record.package;
  const input = { package: pkg, signature: signature as Signed['signature'] };
  assert.equal(readCarriedRegistry({ keys: [] }, input).keyTrust, undefined);
  assert.equal(readCarriedRegistry({ keys: [] }, { ...input, package: record.package }).keyTrust?.status, 'unknown_key');
});

/** A record signed again over a changed package: what another tool could have signed. */
async function resigned(change: (pkg: Signed['package']) => void): Promise<Signed> {
  const record = await signed('did:key');
  change(record.package);
  const envelopeHash = recomputePackageHash(record.package);
  const seed = new Uint8Array(Buffer.from(RFC8032_TEST_1, 'hex'));
  return { ...record, envelopeHash, signature: signEnvelopeHash(envelopeHash, seed, record.signature.kid) as Signed['signature'] };
}

test('check #15: a capture method outside its profile\'s vocabulary is refused, exit 1', async () => {
  // The base is signed under scripted-recomputation, whose vocabulary is script-run and tool-emitted.
  for (const value of ['chat-flow-stream', 'Script-Run', 'script-run ', 'script-run,tool-emitted', '', ['script-run'], { a: 1 }, 7, false]) {
    const r = await verifyWith(await resigned((pkg) => void (pkg.metadata['captureMethod'] = value)));
    assert.equal(r.code, EXIT.verificationFailed, `${JSON.stringify(value)}: ${r.err}`);
    assert.deepEqual(r.failures, ['#15 captureMethod_unknown'], JSON.stringify(value));
  }
  // No producerProfile and no contentProfile: the implicit ai-assisted-analysis profile.
  const implicit = await verifyWith(await resigned((pkg) => void delete pkg['producerProfile']));
  assert.deepEqual(implicit.failures, ['#15 captureMethod_unknown']);
});

test('check #15: a vocabulary word passes, and a profile that cannot be resolved or a record with no capture method is not refused', async () => {
  for (const value of ['script-run', 'tool-emitted']) {
    const r = await verifyWith(await resigned((pkg) => void (pkg.metadata['captureMethod'] = value)));
    assert.equal(r.code, EXIT.ok, r.err);
    assert.deepEqual(r.document.checks['captureMethodVocab'], { status: 'ok', captureMethod: value, profileType: 'scripted-recomputation' });
  }
  for (const value of ['chat-flow-stream', 'anything', '']) {
    const r = await verifyWith(
      await resigned((pkg) => {
        pkg['producerProfile'] = 'org.example.profile/one';
        pkg.metadata['captureMethod'] = value;
      }),
    );
    assert.equal(r.code, EXIT.ok, r.err);
  }
  for (const change of [(pkg: Signed['package']) => void delete pkg.metadata['captureMethod'], (pkg: Signed['package']) => void (pkg.metadata['captureMethod'] = null)]) {
    const r = await verifyWith(await resigned(change));
    assert.equal(r.code, EXIT.ok, r.err);
    assert.equal((r.document.checks['captureMethodVocab'] as Json)['status'], 'no_capture_method');
  }
});

test('sign and view refuse a capture method outside its profile\'s vocabulary: exit 1, nothing printed', async () => {
  const io = memoryIo({ 'in.json': JSON.stringify(fileInput({ captureMethod: 'chat-flow-stream' })), 'f.txt': 'A signed file.\n' }, { [SEED_VARIABLE]: RFC8032_TEST_1_B64 });
  assert.equal(await run(['sign', '--input', 'in.json', '--output-file', 'f.txt'], io), EXIT.verificationFailed);
  assert.deepEqual(io.out, []);
  assert.match(io.err.join(''), /#15 captureMethodVocab: captureMethod_unknown \(alarm\)/);

  const record = await resigned((pkg) => void (pkg.metadata['captureMethod'] = 'chat-flow-stream'));
  const viewIo = memoryIo({ 's.json': JSON.stringify({ package: record.package, envelopeHash: record.envelopeHash, signature: record.signature }) });
  assert.equal(await run(['view', '--signed', 's.json', '--visibility', 'public'], viewIo), EXIT.verificationFailed);
  assert.deepEqual(viewIo.out, []);
});
