// What /verify reads as a commitment. JSON text may be surrounded by space, tab, line
// feed and carriage return (RFC 8259 §2) and by nothing else; a hash, a slug or an
// address is trimmed as typed text is. A commitment whose `packageHash` is the empty
// string names a hash that is not the package's, so the run reports it altered; an
// answer with no `packageHash` is not a commitment.
//
// Fixture: `__fixtures__/q15-self-certified.json` (its README gives the provenance).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { detectInputMode, presentVerification, resolveCommitment, resolveInput, verifyResolved, VerifyFlowError } from './verify-flow.ts';

const TEXT = readFileSync(new URL('./__fixtures__/q15-self-certified.json', import.meta.url), 'utf8').trim();
const BUNDLE = JSON.parse(TEXT) as Record<string, unknown> & { packageHash: string };
const PUBLISHER = 'https://example-publisher.test';
const RECORDS = `${PUBLISHER}/api/records/some-slug/commitment`;
const EVIDENCE = `${PUBLISHER}/api/evidence/some-slug/commitment`;

/** Serve `routes` (URL to JSON body) and 404 everything else, recording each URL requested. */
async function serving<T>(routes: Record<string, unknown>, run: () => Promise<T>): Promise<{ requested: string[]; value: T }> {
  const requested: string[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (input: unknown) => {
    const url = String(input);
    requested.push(url);
    return url in routes ? Response.json(routes[url]) : new Response('', { status: 404 });
  }) as typeof fetch;
  try {
    return { value: await run(), requested };
  } finally {
    globalThis.fetch = real;
  }
}

test('a bundle whose packageHash is the empty string reads altered', async () => {
  const resolved = await resolveInput('bundle', JSON.stringify({ ...BUNDLE, packageHash: '' }));
  const { input, result } = await verifyResolved(resolved);
  assert.equal(result.envelopeIntegrity.status, 'altered');
  assert.equal(presentVerification(resolved, input, result).verdict.headline, 'Verification failed');
});

test('a bundle with no packageHash, or a null one, is not a commitment', async () => {
  for (const packageHash of [undefined, null]) {
    await assert.rejects(
      resolveCommitment('bundle', JSON.stringify({ ...BUNDLE, packageHash })),
      (err) => err instanceof VerifyFlowError && /it has no `packageHash`/.test(err.message),
    );
  }
});

test('an address that answers with no packageHash is passed over for the next one', async () => {
  const { packageHash: _none, ...noHash } = BUNDLE;
  const { requested, value } = await serving({ [RECORDS]: noHash, [EVIDENCE]: BUNDLE }, () =>
    resolveCommitment('hash', 'some-slug', undefined, { host: PUBLISHER }),
  );
  assert.deepEqual(requested, [RECORDS, EVIDENCE]);
  assert.equal(value.commitment.packageHash, BUNDLE.packageHash);
});

test('an address that answers with an empty packageHash has answered', async () => {
  const { requested, value } = await serving({ [RECORDS]: { ...BUNDLE, packageHash: '' }, [EVIDENCE]: BUNDLE }, () =>
    resolveCommitment('hash', 'some-slug', undefined, { host: PUBLISHER }),
  );
  assert.deepEqual(requested, [RECORDS]);
  assert.equal(value.commitment.packageHash, '');
});

test('JSON white space around a bundle is accepted', async () => {
  for (const text of [`\n${TEXT}`, `${TEXT}\r\n`, ` \t\r\n${TEXT} \t\r\n`]) {
    assert.equal(detectInputMode(text), 'bundle');
    assert.equal((await resolveCommitment('bundle', text)).commitment.packageHash, BUNDLE.packageHash);
  }
});

test('any other character around a bundle is not JSON', async () => {
  for (const c of ['\u00a0', '\ufeff', '\f', '\v', '\u2028', '\u3000']) {
    for (const text of [c + TEXT, TEXT + c]) {
      const at = `U+${c.charCodeAt(0).toString(16).padStart(4, '0')}`;
      assert.equal(detectInputMode(text), 'bundle', at);
      await assert.rejects(resolveCommitment('bundle', text), /^Error: That bundle is not valid JSON\.$/, at);
    }
  }
});

test('the page passes a bundle on as it was given', () => {
  const page = readFileSync(new URL('../components/Verifier.tsx', import.meta.url), 'utf8');
  assert.match(page, /await resolveInput\(\s*mode,\s*input,/);
});

test('a slug or an address is trimmed as typed text is', async () => {
  const { value: slug } = await serving({ [RECORDS]: BUNDLE }, () =>
    resolveCommitment('hash', '\u00a0some-slug \n', undefined, { host: PUBLISHER }),
  );
  assert.equal(slug.url, RECORDS);
  const { value: address } = await serving({ [RECORDS]: BUNDLE }, () => resolveCommitment('url', ` ${RECORDS}\u00a0`));
  assert.equal(address.url, RECORDS);
});
