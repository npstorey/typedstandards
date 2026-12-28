// A record's file is UTF-8 text. One that is not is refused before check #1
// (specification §8.2), on each path a file's bytes arrive by: an uploaded bundle, a
// commitment fetched by address, and a package fetched from `packageUrl`. One byte
// order mark at the very start is skipped. The refusal stops the verification, as a
// repeated member name does (repeated-member-name.test.ts). A key document is read by
// the same rules; one they refuse is not used, a step says so, and the run goes on.
//
// Fixture: `__fixtures__/q15-self-certified.json` (its README gives the provenance),
// served and uploaded as bytes. The bytes that are not UTF-8 are made here, by
// setting one byte of the package's signed summary to 0xff.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { HOST_DIRECTORY_PATH } from './host-directory.ts';
import { HOST_DIRECTORY, NotUtf8Error, readUploadedBundle, recheckKeyTrustLive, resolveCommitment, resolveInput, verifyResolved, VerifyFlowError, type ResolveStep } from './verify-flow.ts';

const TEXT = readFileSync(new URL('./__fixtures__/q15-self-certified.json', import.meta.url), 'utf8');
const BUNDLE = JSON.parse(TEXT) as { packageHash: string; package: { summary: string } };
const PUBLISHER = 'https://example-publisher.test';
const RECORDS = `${PUBLISHER}/api/records/some-slug/commitment`;
const PACKAGE_URL = `${PUBLISHER}/packages/record.json`;
const BOM = [0xef, 0xbb, 0xbf];

const utf8 = (text: string): Uint8Array<ArrayBuffer> => new Uint8Array(new TextEncoder().encode(text));

/** `text`'s bytes with the first byte of the package's summary set to one UTF-8 never holds. */
function notUtf8(text: string): Uint8Array<ArrayBuffer> {
  const at = text.indexOf(BUNDLE.package.summary);
  assert.ok(at > 0);
  const bytes = utf8(text);
  bytes[utf8(text.slice(0, at)).length] = 0xff;
  return bytes;
}

function refusal(source: RegExp): (err: unknown) => boolean {
  return (err) => {
    assert.ok(err instanceof NotUtf8Error && err instanceof VerifyFlowError, String(err));
    assert.match(err.message, source);
    assert.match(err.message, /is not UTF-8 text/);
    return true;
  };
}

/** Serve `routes` (URL to body bytes, as `type`) and 404 everything else, recording each URL requested. */
async function serving<T>(routes: Record<string, Uint8Array<ArrayBuffer>>, run: () => Promise<T>, type = 'application/json'): Promise<{ requested: string[]; value: T }> {
  const requested: string[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: unknown) => {
    const url = String(input);
    requested.push(url);
    return routes[url] ? new Response(routes[url], { headers: { 'content-type': type } }) : new Response('', { status: 404 });
  }) as typeof fetch;
  try {
    return { value: await run(), requested };
  } finally {
    globalThis.fetch = real;
  }
}

test('an uploaded file that is not UTF-8 is refused, whether or not it starts with a byte order mark', async () => {
  await assert.rejects(readUploadedBundle(new Blob([notUtf8(TEXT)])), refusal(/^That file /));
  await assert.rejects(readUploadedBundle(new Blob([new Uint8Array([...BOM, ...notUtf8(TEXT)])])), refusal(/^That file /));
  const utf16 = new Uint8Array(Buffer.from(`\ufeff${TEXT}`, 'utf16le'));
  await assert.rejects(readUploadedBundle(new Blob([utf16])), refusal(/^That file /));
});

test('an uploaded UTF-8 file is read as its text, and one byte order mark at its start is skipped', async () => {
  assert.equal(await readUploadedBundle(new Blob([utf8(TEXT)])), TEXT);
  const text = await readUploadedBundle(new Blob([new Uint8Array([...BOM, ...utf8(TEXT)])]));
  assert.equal(text, TEXT);
  const { result } = await verifyResolved(await resolveInput('bundle', text));
  assert.equal(result.envelopeIntegrity.status, 'verified');
  await assert.rejects(readUploadedBundle(new Blob([new Uint8Array([...BOM, ...BOM, ...utf8(TEXT)])])), /^Error: That file is not valid JSON\.$/, 'a second mark');
});

test('a fetched commitment that is not UTF-8 is refused, and no other address is tried', async () => {
  for (const type of ['application/json', 'text/plain; charset=utf-8']) {
    const { requested } = await serving(
      { [RECORDS]: notUtf8(TEXT), [`${PUBLISHER}/api/evidence/some-slug/commitment`]: utf8(TEXT) },
      () =>
        assert.rejects(
          resolveCommitment('hash', 'some-slug', undefined, { host: PUBLISHER }),
          refusal(/^The commitment at example-publisher\.test\/api\/records\/some-slug\/commitment /),
        ),
      type,
    );
    assert.deepEqual(requested, [RECORDS]);
  }
});

test('a fetched package that is not UTF-8 is refused, not read as unavailable', async () => {
  const { package: pkg, ...view } = BUNDLE;
  const steps: ResolveStep[] = [];
  const { requested } = await serving(
    { [RECORDS]: utf8(JSON.stringify({ ...view, packageUrl: PACKAGE_URL })), [PACKAGE_URL]: notUtf8(JSON.stringify(pkg)) },
    () =>
      assert.rejects(
        resolveInput('hash', 'some-slug', undefined, (s) => steps.push(s), { host: PUBLISHER }),
        refusal(/^The package at example-publisher\.test\/packages\/record\.json /),
      ),
  );
  assert.deepEqual(requested, [RECORDS, PACKAGE_URL]);
  assert.deepEqual(steps.map((s) => s.key), ['commitment']);
});

test('a fetched commitment that starts with one byte order mark is read', async () => {
  const { value } = await serving({ [RECORDS]: new Uint8Array([...BOM, ...utf8(TEXT)]) }, () =>
    resolveCommitment('hash', 'some-slug', undefined, { host: PUBLISHER }),
  );
  assert.equal(value.commitment.packageHash, BUNDLE.packageHash);
});

// --- The key document a record declares -------------------------------------------------

const REGISTRY_URL = `${PUBLISHER}/.well-known/typed-publisher.json`;
const KEY = { ...(BUNDLE as unknown as { signature: { kid: string; publicKey: string } }).signature };
/** A key document that lists the fixture's key as revoked, so that reading it shows. */
const REGISTRY = JSON.stringify({ publisher: 'Example', keys: [{ kid: KEY.kid, publicKey: KEY.publicKey, status: 'revoked' }] });
const UNREADABLE: Array<[string, Uint8Array<ArrayBuffer>]> = [
  ['not UTF-8', (() => { const b = utf8(REGISTRY); b[REGISTRY.indexOf('Example')] = 0xff; return b; })()],
  ['a repeated member name', utf8(REGISTRY.replace('{', '{"publisher":"Other",'))],
];

/** Run the fixture as a bundle that declares REGISTRY_URL, served as `bytes`. */
async function withKeyDocument(bytes: Uint8Array<ArrayBuffer>) {
  const steps: ResolveStep[] = [];
  const { value } = await serving({ [REGISTRY_URL]: bytes }, async () => {
    const resolved = await resolveInput('bundle', JSON.stringify({ ...BUNDLE, trustRegistryUrl: REGISTRY_URL }), undefined, (s) => steps.push(s));
    return { resolved, ...(await verifyResolved(resolved)) };
  });
  return { ...value, step: steps.find((s) => s.key === 'registry') };
}

test('a key document that is UTF-8 is read, with one byte order mark at its start or none', async () => {
  for (const bytes of [utf8(REGISTRY), new Uint8Array([...BOM, ...utf8(REGISTRY)])]) {
    const { result, step } = await withKeyDocument(bytes);
    assert.equal(step?.label, 'Fetched publisher trust registry');
    assert.equal(result.keyTrust?.status, 'revoked');
  }
});

test('a key document that is not UTF-8, or repeats a member name, is not used: a step says so and the run goes on', async () => {
  for (const [what, bytes] of UNREADABLE) {
    const { resolved, result, step } = await withKeyDocument(bytes);
    assert.equal(step?.label, 'The declared trust registry could not be read — the signing key was not checked against one', what);
    assert.equal(step?.state, 'skipped', what);
    assert.equal(resolved.registry, undefined, what);
    assert.equal(result.envelopeIntegrity.status, 'verified', what);
    assert.equal(result.keyTrust?.status, 'self_certified', what);
  }
});

test('the live re-check does not use a key document that is not UTF-8 or repeats a member name', async () => {
  const { resolved, input, result } = await withKeyDocument(utf8(REGISTRY));
  const directory = utf8(JSON.stringify(HOST_DIRECTORY));
  for (const [what, bytes] of UNREADABLE) {
    await serving({ [REGISTRY_URL]: bytes, [HOST_DIRECTORY_PATH]: directory }, () =>
      assert.rejects(
        recheckKeyTrustLive(resolved.commitment, result, input),
        /^Error: The live registry at example-publisher\.test\/\.well-known\/typed-publisher\.json is not a valid trust registry\.$/,
        what,
      ),
    );
  }
});
