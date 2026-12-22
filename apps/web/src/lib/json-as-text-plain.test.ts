// A JSON body served as `text/plain` is read as JSON (typedstandards#140). A raw file
// address on a code host serves every file as `text/plain; charset=utf-8`, so a bundle
// committed to a public repository used to be refused by its content type, before its
// body was read. An HTML body (an auth wall or a sign-in page) is still refused with
// the same message, whatever content type it is served as.
//
// Fixtures: `q15-self-certified.json` in this directory's __fixtures__ (provenance in
// that directory's README.md), and verify-core's negative vector
// `repeated-member-name.bundle.json` (provenance in its own README.md), both served
// unchanged by a stubbed fetch. The HTML is synthetic.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { NotIJsonError, resolveInput, VerifyFlowError, type ResolvedInput } from './verify-flow.ts';

const BUNDLE_TEXT = readFileSync(new URL('./__fixtures__/q15-self-certified.json', import.meta.url), 'utf8');
const REPEATED_NAME_TEXT = readFileSync(
  new URL('../../../../packages/verify-core/src/__fixtures__/repeated-member-name.bundle.json', import.meta.url),
  'utf8',
);
const HTML = '<!doctype html><html><head><title>Sign in</title></head><body>Sign in to continue</body></html>';
const ADDRESS = 'https://raw.example.test/account/repository/main/bundles/record.bundle.json';
const RAW_CONTENT_TYPE = 'text/plain; charset=utf-8';

/** Resolve `ADDRESS` with every request answered 200 by `body` as `contentType`. */
async function resolveServed(body: string, contentType: string): Promise<ResolvedInput> {
  const real = globalThis.fetch;
  globalThis.fetch = (() =>
    Promise.resolve(new Response(body, { status: 200, headers: { 'content-type': contentType } }))) as typeof globalThis.fetch;
  try {
    return await resolveInput('url', ADDRESS);
  } finally {
    globalThis.fetch = real;
  }
}

/** The message every body that is not JSON is refused with. */
function notJson(contentType: string): (err: unknown) => boolean {
  return (err: unknown) => {
    assert.ok(err instanceof VerifyFlowError, `a VerifyFlowError, not ${String(err)}`);
    assert.equal(
      err.message,
      `raw.example.test/account/repository/main/bundles/record.bundle.json did not return JSON (content-type "${contentType}") — it may be an auth wall or a wrong URL.`,
    );
    return true;
  };
}

for (const contentType of ['application/json', RAW_CONTENT_TYPE, 'text/plain', 'Text/Plain;charset=UTF-8']) {
  test(`a bundle served as ${contentType} is read`, async () => {
    const bundle = JSON.parse(BUNDLE_TEXT) as { package: unknown };
    const resolved = await resolveServed(BUNDLE_TEXT, contentType);
    assert.deepEqual(resolved.commitment, bundle);
    assert.deepEqual(resolved.pkg, bundle.package);
    assert.equal(resolved.sources.commitment.url, ADDRESS);
  });
}

for (const contentType of ['text/html', 'text/html; charset=utf-8', RAW_CONTENT_TYPE, 'application/json']) {
  test(`an HTML body served as ${contentType} is refused`, async () => {
    await assert.rejects(resolveServed(HTML, contentType), notJson(contentType));
  });
}

test('a JSON body served as text/html is still refused: only text/plain is read', async () => {
  await assert.rejects(resolveServed(BUNDLE_TEXT, 'text/html'), notJson('text/html'));
});

test('a bundle served as text/plain that repeats a member name is refused as not I-JSON', async () => {
  await assert.rejects(resolveServed(REPEATED_NAME_TEXT, RAW_CONTENT_TYPE), NotIJsonError);
});
