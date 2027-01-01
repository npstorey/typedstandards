// The shape of a commitment view's `lifecycle` member (specification §8.8.1, §8.10.4): an
// object whose `withdrawnAt`, `withdrawnReason`, `reinstatedAt` and `reinstatedReason` are
// strings. The member, or a field of it, that is absent or null is accepted. Any other type
// is refused.
//
// The /verify page and the command line's `verify` each hold this rule, so every case runs
// through both: the page's `resolveInput` and `verifyResolved`, and the command's `run` over
// an in-memory `Io`, loaded at run time by path. The record is signed here with a throwaway
// key; no fixture file.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { recomputePackageHash } from '@typedstandards/verify-core';
import { VerifyFlowError, presentVerification, resolveInput, verifyResolved, type InputMode } from './verify-flow.ts';

type Json = Record<string, unknown>;
interface MemoryIo {
  out: string[];
  err: string[];
}
const cliSource = (name: string) => fileURLToPath(new URL(`../../../../packages/cli/src/${name}`, import.meta.url));
const { run } = (await import(cliSource('run.ts'))) as { run(argv: readonly string[], io: MemoryIo): Promise<number> };
const { memoryIo } = (await import(cliSource('harness.test.ts'))) as { memoryIo(files: Record<string, string>): MemoryIo };
const { EXIT } = (await import(cliSource('errors.ts'))) as { EXIT: { ok: number; usage: number } };

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const signatureOf = (hash: string) => ({
  algorithm: 'Ed25519',
  publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
  signature: sign(null, Buffer.from(hash, 'utf8'), privateKey).toString('base64'),
});
const PKG = { type: 'content/analysis/v1', metadata: { createdAt: '2026-09-01T00:00:00.000Z' }, output: 'A note.' };
const PACKAGE_HASH = recomputePackageHash(PKG);
const VIEW = { protocolVersion: '0.1.0', packageHash: PACKAGE_HASH, visibility: 'public', signature: signatureOf(PACKAGE_HASH), package: PKG };

const WITHDRAWN = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'a stated reason' };
const REINSTATED = { ...WITHDRAWN, status: 'active', reinstatedAt: '2026-09-04T00:00:00.000Z', reinstatedReason: 'another reason' };
const FIELDS = ['withdrawnAt', 'withdrawnReason', 'reinstatedAt', 'reinstatedReason'] as const;

/** What `/verify` does with the text of a view: a refusal's message, or the #10 row and its status. */
async function page(text: string, mode: InputMode = 'bundle') {
  let resolved: Awaited<ReturnType<typeof resolveInput>>;
  try {
    resolved = await resolveInput(mode, text);
  } catch (err) {
    assert.ok(err instanceof VerifyFlowError, `a refusal the page words itself: ${String(err)}`);
    return { refused: err.message };
  }
  const { input, result } = await verifyResolved(resolved);
  const row = presentVerification(resolved, input, result).rows.find((r) => r.num === '10');
  return { status: result.lifecycle.status, row };
}

/** What the command does with it: a refusal's message, or the status. */
async function command(text: string) {
  const io = memoryIo({ 'view.json': text });
  const code = await run(['verify', '--input', 'view.json', '--json'], io);
  if (code === EXIT.usage) return { refused: io.err.join('') };
  return { status: (JSON.parse(io.out.join('')) as { lifecycle: { status: string } }).lifecycle.status };
}

const textOf = (more: Json) => JSON.stringify({ ...VIEW, ...more });

// --- Accepted: absent or null -------------------------------------------------------

test('a view with no lifecycle member is accepted', async () => {
  const text = textOf({});
  assert.equal((await page(text)).status, 'active');
  assert.equal((await command(text)).status, 'active');
});

test('a lifecycle member that is null is accepted, and reads as an absent one', async () => {
  const text = textOf({ lifecycle: null });
  assert.deepEqual(await page(text), await page(textOf({})));
  assert.equal((await command(text)).status, 'active');
});

test('a lifecycle member whose fields are absent is accepted', async () => {
  for (const lifecycle of [{}, { status: 'active' }, { withdrawnAt: WITHDRAWN.withdrawnAt }]) {
    const text = textOf({ lifecycle });
    const status = 'withdrawnAt' in lifecycle ? 'withdrawn' : 'active';
    assert.equal((await page(text)).status, status);
    assert.equal((await command(text)).status, status);
  }
});

for (const field of FIELDS) {
  test(`a lifecycle member whose ${field} is null is accepted, and reads as one without it`, async () => {
    const text = textOf({ lifecycle: { ...REINSTATED, [field]: null } });
    const without: Json = { ...REINSTATED };
    delete without[field];
    const shown = await page(text);
    assert.ok(shown.row, 'the record is verified');
    assert.deepEqual(shown, await page(textOf({ lifecycle: without })));
    assert.equal((await command(text)).status, shown.status);
  });
}

test('a lifecycle member of the stated shape is accepted, and its own status is not read', async () => {
  for (const [lifecycle, status] of [
    [WITHDRAWN, 'withdrawn'],
    [REINSTATED, 'active'],
    [{ ...WITHDRAWN, status: 5 }, 'withdrawn'],
  ] as const) {
    const text = textOf({ lifecycle });
    assert.equal((await page(text)).status, status);
    assert.equal((await command(text)).status, status);
  }
});

// --- Refused: another type -----------------------------------------------------------

const NOT_AN_OBJECT = 'This record\'s `lifecycle` member is not an object, so it was not verified.';
const notAString = (field: string) => `This record's \`lifecycle.${field}\` is not a string, so it was not verified.`;

test('a lifecycle member that is not an object is refused', async () => {
  for (const lifecycle of ['withdrawn', '', 5, 0, true, false, [], [WITHDRAWN]]) {
    const text = textOf({ lifecycle });
    assert.deepEqual(await page(text), { refused: NOT_AN_OBJECT }, JSON.stringify(lifecycle));
    assert.match((await command(text)).refused ?? '', /--input: lifecycle must be an object/, JSON.stringify(lifecycle));
  }
});

for (const field of FIELDS) {
  test(`a lifecycle member whose ${field} is not a string is refused`, async () => {
    for (const value of [5, 0, true, false, {}, []]) {
      const text = textOf({ lifecycle: { ...REINSTATED, [field]: value } });
      assert.deepEqual(await page(text), { refused: notAString(field) }, JSON.stringify(value));
      assert.match((await command(text)).refused ?? '', new RegExp(`--input: lifecycle\\.${field} must be a string`), JSON.stringify(value));
    }
  });
}

test('a member of the wrong shape is refused beside a signed withdrawal too', async () => {
  const node = {
    type: 'attestation/withdraws/v1',
    targetNodeId: PACKAGE_HASH,
    signer: { bindingTier: 'platform', identifier: 'platform:example-publisher', displayName: 'Example' },
    metadata: { createdAt: '2026-09-02T00:00:00.000Z' },
    reason: 'a stated reason',
  };
  const nodeId = recomputePackageHash(node);
  const text = textOf({ lifecycleAttestations: [{ node, nodeId, signature: signatureOf(nodeId) }], lifecycle: { ...WITHDRAWN, withdrawnReason: 5 } });
  assert.deepEqual(await page(text), { refused: notAString('withdrawnReason') });
  assert.match((await command(text)).refused ?? '', /--input: lifecycle\.withdrawnReason must be a string/);
});

test('a hosted view of the wrong shape is refused as it answered: no other address is asked', async () => {
  const real = globalThis.fetch;
  const asked: string[] = [];
  globalThis.fetch = async (url) => {
    asked.push(String(url));
    return new Response(textOf({ lifecycle: 'withdrawn' }), { headers: { 'content-type': 'application/json' } });
  };
  try {
    assert.deepEqual(await page('https://publisher.example/records/a-record', 'url'), { refused: NOT_AN_OBJECT });
  } finally {
    globalThis.fetch = real;
  }
  assert.deepEqual(asked, ['https://publisher.example/api/records/a-record/commitment']);
});
