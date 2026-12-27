// `declare` (hub ADR-0040; spec §8.15): a host signs its declaration, `view` makes
// the file the host serves at /.well-known/typed-host.json (ADR-0040 §C), `verify`
// reads it, and a withdrawal under the declaration's own key reads withdrawn while
// one under another key does not (ADR-0040 §F).
//
// Every run is the built bin in a child process, as a host runs it. produce-core's
// builder is read through its namespace, so this file links before it exports
// `buildHostNode`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as produceCore from '@typedstandards/produce-core';
import { deriveKeyDerivedIdentifierFromKey } from '@typedstandards/produce-core';
import { EXIT } from './errors.ts';
import { RFC8032_TEST_1, RFC8032_TEST_1_B64, SEED_VARIABLE, cli, newSeed, scratch } from './harness.test.ts';

type Json = Record<string, unknown>;

const fixture = (name: string): string =>
  readFileSync(new URL(`../../produce-core/src/__fixtures__/${name}`, import.meta.url), 'utf8');

/** The spec §8.15.1 example payload: a declaration that asks to be listed. */
const S8151 = JSON.parse(fixture('host-s8151-payload.json')) as Json;
/** The reference application's documented example, `type` included. */
const WEBSITE_TEXT = fixture('host-website-payload.json');

const REGISTRY_URL = 'https://records.example.org/.well-known/typed-publisher.json';
const HOST_SIGNER = { bindingTier: 'organization', identifier: 'adopter:example-host', displayName: 'Example Host' };

/** A declaration input with every fill supplied, under a registry-bound signer. */
function hostInput(extra: Json = {}): Json {
  return {
    packageId: 'cccccccc-dddd-4eee-8fff-aaaaaaaaaaaa',
    createdAt: '2026-12-01T00:00:00.000Z',
    signingKeyId: 'adopter:test-key-1',
    signer: HOST_SIGNER,
    ...structuredClone(S8151),
    ...extra,
  };
}

interface Signed {
  package: Json & { signer: Json };
  envelopeHash: string;
  signature: Json;
}

function declare(dir: ReturnType<typeof scratch>, seedB64: string, input: Json | string) {
  const text = typeof input === 'string' ? input : JSON.stringify(input);
  return cli(['declare', '--input', dir.write('host.json', text)], { env: { [SEED_VARIABLE]: seedB64 } });
}

function viewOf(dir: ReturnType<typeof scratch>, declaration: string, withdrawals: string[] = [], registry = true) {
  return cli([
    'view', '--signed', dir.write('declaration.json', declaration), '--visibility', 'public',
    ...(registry ? ['--trust-registry-url', REGISTRY_URL] : []),
    ...withdrawals.flatMap((w, i) => ['--withdrawal', dir.write(`withdrawal-${i}.json`, w)]),
  ]);
}

function withdraw(seedB64: string, targetNodeId: string, signer: Json) {
  return cli(['withdraw', '--input', '-'], {
    env: { [SEED_VARIABLE]: seedB64 },
    stdin: JSON.stringify({ targetNodeId, reason: 'The host no longer asks to be listed.', signer }),
  });
}

// --- T1-3: sign, verify ------------------------------------------------------------

test('declare signs a declaration from an input file, and verify reads it verified with check #12 ok', async () => {
  const dir = scratch();
  try {
    const seed = newSeed();
    const d = declare(dir, seed.b64, hostInput());
    assert.equal(d.code, EXIT.ok, d.err);
    const signed = d.json() as unknown as Signed;
    assert.deepEqual(Object.keys(signed), ['package', 'envelopeHash', 'signature']);

    // The package is produce-core's node for the same input, byte for byte.
    const buildHostNode = (produceCore as Json)['buildHostNode'] as (i: Json) => { node: Json; nodeId: string };
    assert.equal(typeof buildHostNode, 'function', 'produce-core exports buildHostNode');
    const built = buildHostNode(hostInput());
    assert.equal(JSON.stringify(signed.package), JSON.stringify(built.node));
    assert.equal(signed.envelopeHash, built.nodeId);
    assert.equal(signed.package['type'], 'content/host/v1');
    assert.doesNotMatch(d.err, /#12/);

    const v = cli(['verify', '--input', dir.write('signed.json', d.out), '--json']);
    assert.equal(v.code, EXIT.ok, v.err);
    const out = v.json() as { ok: boolean; nodeId: string; failures: unknown[]; checks: Json };
    assert.equal(out.ok, true);
    assert.equal(out.nodeId, signed.envelopeHash);
    assert.deepEqual(out.failures, []);
    assert.deepEqual(out.checks['envelopeIntegrity'], { status: 'verified' });
    assert.equal(out.checks['signatureValid'], true);
    assert.deepEqual(out.checks['typeResolution'], { status: 'ok', type: 'content/host/v1' });
    assert.doesNotMatch(v.err, /#12/);
  } finally {
    dir.cleanup();
  }
});

// --- T1-3: the served file -----------------------------------------------------------

test('view writes the file ADR-0040 §C names: the commitment view, the package inline, trustRegistryUrl; verify reads it', () => {
  const dir = scratch();
  try {
    const d = declare(dir, newSeed().b64, hostInput());
    assert.equal(d.code, EXIT.ok, d.err);
    const signed = d.json() as unknown as Signed;
    const view = viewOf(dir, d.out);
    assert.equal(view.code, EXIT.ok, view.err);
    const file = view.json();
    assert.equal(file['packageHash'], signed.envelopeHash);
    assert.deepEqual(file['package'], signed.package, 'the package inline, as signed');
    assert.deepEqual(file['signature'], signed.signature);
    assert.equal(file['trustRegistryUrl'], REGISTRY_URL);
    assert.equal(file['type'], 'content/host/v1');
    assert.equal(file['visibility'], 'public');
    assert.ok(!('lifecycleAttestations' in file));

    const v = cli(['verify', '--input', dir.write('typed-host.json', view.out), '--json']);
    assert.equal(v.code, EXIT.ok, v.err);
    const out = v.json() as { ok: boolean; nodeId: string; lifecycle: { status: string } };
    assert.equal(out.ok, true);
    assert.equal(out.nodeId, signed.envelopeHash);
    assert.equal(out.lifecycle.status, 'active');
  } finally {
    dir.cleanup();
  }
});

test('view refuses a declaration with no --trust-registry-url, naming ADR-0040 §C, a self-certifying signer\'s included', () => {
  const dir = scratch();
  try {
    const d = declare(dir, newSeed().b64, hostInput({ signer: { bindingTier: 'pseudonymous', displayName: 'Example Records' }, signingKeyId: undefined }));
    assert.equal(d.code, EXIT.ok, d.err);
    const view = viewOf(dir, d.out, [], false);
    assert.equal(view.code, EXIT.usage);
    assert.equal(view.stdout.length, 0);
    assert.match(view.err, /--trust-registry-url is required for a content\/host\/v1 declaration/);
    assert.match(view.err, /ADR-0040 §C/);
    assert.equal(viewOf(dir, d.out).code, EXIT.ok);
  } finally {
    dir.cleanup();
  }
});

// --- T1-3: withdrawal (ADR-0040 §F) ----------------------------------------------------

test('a withdrawal signed by the declaration\'s own key reads withdrawn, carried in lifecycleAttestations', () => {
  const dir = scratch();
  try {
    const seed = newSeed();
    const d = declare(dir, seed.b64, hostInput());
    assert.equal(d.code, EXIT.ok, d.err);
    const signed = d.json() as unknown as Signed;
    const w = withdraw(seed.b64, signed.envelopeHash, signed.package.signer);
    assert.equal(w.code, EXIT.ok, w.err);
    const withdrawal = w.json() as { node: Json; nodeId: string };
    assert.equal(withdrawal.node['type'], 'attestation/withdraws/v1');
    assert.equal(withdrawal.node['targetNodeId'], signed.envelopeHash);

    const view = viewOf(dir, d.out, [w.out]);
    assert.equal(view.code, EXIT.ok, view.err);
    const file = view.json();
    const carried = file['lifecycleAttestations'] as Array<{ nodeId: string }>;
    assert.equal(carried.length, 1);
    assert.equal(carried[0].nodeId, withdrawal.nodeId);
    assert.equal((file['lifecycle'] as { status: string }).status, 'withdrawn');

    const v = cli(['verify', '--input', dir.write('typed-host.json', view.out), '--json']);
    assert.equal(v.code, EXIT.ok, v.err);
    const lifecycle = v.json()['lifecycle'] as { status: string; chain: Array<{ keyBound?: boolean }> };
    assert.equal(lifecycle.status, 'withdrawn');
    assert.equal(lifecycle.chain.length, 1);
    assert.equal(lifecycle.chain[0].keyBound, true);
  } finally {
    dir.cleanup();
  }
});

test('a withdrawal signed by another key, naming the declaration\'s signer, does not read withdrawn', () => {
  const dir = scratch();
  try {
    const d = declare(dir, newSeed().b64, hostInput());
    assert.equal(d.code, EXIT.ok, d.err);
    const signed = d.json() as unknown as Signed;
    const w = withdraw(newSeed().b64, signed.envelopeHash, signed.package.signer);
    assert.equal(w.code, EXIT.ok, w.err);

    const view = viewOf(dir, d.out, [w.out]);
    assert.equal(view.code, EXIT.ok, view.err);
    assert.equal((view.json()['lifecycle'] as { status: string }).status, 'active');
    const v = cli(['verify', '--input', dir.write('typed-host.json', view.out), '--json']);
    assert.equal(v.code, EXIT.ok, v.err);
    const lifecycle = v.json()['lifecycle'] as { status: string; chain: Array<{ keyBound?: boolean }> };
    assert.equal(lifecycle.status, 'active');
    assert.equal(lifecycle.chain.length, 1, 'surfaced in the chain');
    assert.equal(lifecycle.chain[0].keyBound, false);
  } finally {
    dir.cleanup();
  }
});

test('self-certifying signer: the seed fills the did:key; withdraw under another seed exits 1, under its own reads withdrawn', () => {
  const dir = scratch();
  try {
    const seed = newSeed();
    const identifier = deriveKeyDerivedIdentifierFromKey(seed.bytes);
    const input = hostInput({ signer: { bindingTier: 'pseudonymous', displayName: 'Example Records' } });
    delete input['signingKeyId'];
    const d = declare(dir, seed.b64, input);
    assert.equal(d.code, EXIT.ok, d.err);
    const signed = d.json() as unknown as Signed;
    assert.equal(signed.package.signer['identifier'], identifier);
    assert.equal((signed.package['metadata'] as Json)['signingKeyId'], identifier);

    const other = withdraw(newSeed().b64, signed.envelopeHash, signed.package.signer);
    assert.equal(other.code, EXIT.verificationFailed);
    assert.equal(other.stdout.length, 0);

    const own = withdraw(seed.b64, signed.envelopeHash, signed.package.signer);
    assert.equal(own.code, EXIT.ok, own.err);
    const view = viewOf(dir, d.out, [own.out]);
    assert.equal(view.code, EXIT.ok, view.err);
    assert.equal((view.json()['lifecycle'] as { status: string }).status, 'withdrawn');
  } finally {
    dir.cleanup();
  }
});

// --- The reference application's documented example (ADR-0040 Consequences) ----------

test('declare signs the reference application\'s documented example as written, type included, no field renamed or retyped', () => {
  const dir = scratch();
  try {
    const example = JSON.parse(WEBSITE_TEXT) as Json;
    const d = declare(dir, newSeed().b64, { ...example, signer: HOST_SIGNER });
    assert.equal(d.code, EXIT.ok, d.err);
    const pkg = (d.json() as unknown as Signed).package;
    for (const [key, value] of Object.entries(example)) assert.deepEqual(pkg[key], value, key);
  } finally {
    dir.cleanup();
  }
});

// --- Fills and determinism -------------------------------------------------------------

test('declare fills packageId and createdAt when absent, and the same input and seed print the same bytes', () => {
  const dir = scratch();
  try {
    const seed = newSeed();
    const a = declare(dir, seed.b64, hostInput());
    const b = declare(dir, seed.b64, hostInput());
    assert.equal(a.code, EXIT.ok, a.err);
    assert.equal(a.out, b.out);

    const input = hostInput();
    delete input['packageId'];
    delete input['createdAt'];
    const filled = declare(dir, seed.b64, input);
    assert.equal(filled.code, EXIT.ok, filled.err);
    const metadata = (filled.json() as unknown as Signed).package['metadata'] as Json;
    assert.match(metadata['packageId'] as string, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    assert.match(metadata['createdAt'] as string, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  } finally {
    dir.cleanup();
  }
});

// --- Refusals ----------------------------------------------------------------------------

test('declare refuses, exit 2 and nothing on stdout: a member outside the declaration by name, a missing or malformed field', () => {
  const dir = scratch();
  try {
    const seed = newSeed().b64;
    const cases: Array<[Json | string, RegExp]> = [
      [hostInput({ subjectCategoryFilter: ['x'] }), /subjectCategoryFilter is not a field of a content\/host\/v1 declaration/],
      [hostInput({ output: 'x' }), /output is not a field of a content\/host\/v1 declaration/],
      [hostInput({ targetNodeId: 'a'.repeat(64) }), /targetNodeId is not a field of a content\/host\/v1 declaration/],
      [hostInput({ type: 'content/layout/v1' }), /type must be content\/host\/v1 when present/],
      [hostInput({ hostIdentifier: undefined }), /buildHostNode: hostIdentifier is required/],
      [hostInput({ hostIdentifier: 'https://records.example.org/' }), /buildHostNode: hostIdentifier must be an https origin/],
      [hostInput({ hostIdentifier: 'http://records.example.org' }), /buildHostNode: hostIdentifier must be an https origin/],
      [hostInput({ listIn: 'https://typedstandards.org' }), /buildHostNode: listIn must be an array of strings/],
      [hostInput({ listIn: [] }), /buildHostNode: listIn must not be empty/],
      [hostInput({ displayName: '' }), /buildHostNode: displayName must not be empty/],
      [hostInput({ requiresAdversarialEvalOnPublication: 'yes' }), /buildHostNode: requiresAdversarialEvalOnPublication must be a boolean or an object/],
      [hostInput({ signer: undefined }), /signer is required/],
      [hostInput({ signer: { bindingTier: 'organization' } }), /signer\.displayName must be a string/],
      [hostInput({ packageId: '' }), /packageId must not be empty/],
      ['[]', /the input must be a JSON object/],
    ];
    for (const [input, message] of cases) {
      const r = declare(dir, seed, input);
      assert.equal(r.code, EXIT.usage, `${String(message)}: ${r.err}`);
      assert.equal(r.stdout.length, 0);
      assert.match(r.err, message);
    }
  } finally {
    dir.cleanup();
  }
});

// `declare` runs its own offline verification before it prints, as `sign` does.
test('declare exits 1 and prints nothing when its signer names the did:key of another key (#14)', () => {
  const dir = scratch();
  try {
    const naming = (seed: Uint8Array) =>
      declare(dir, RFC8032_TEST_1_B64, {
        hostIdentifier: 'https://records.example.org',
        signer: { bindingTier: 'pseudonymous', displayName: 'Example Host', identifier: deriveKeyDerivedIdentifierFromKey(seed) },
      });
    const own = naming(Buffer.from(RFC8032_TEST_1, 'hex'));
    assert.equal(own.code, EXIT.ok, own.err);

    const other = naming(new Uint8Array(32).fill(2));
    assert.match(other.err, /#14 signerIdentity: key_derived_mismatch \(alarm\)/);
    assert.equal(other.code, EXIT.verificationFailed);
    assert.equal(other.stdout.length, 0);
  } finally {
    dir.cleanup();
  }
});

test('declare with no signing seed exits 3, naming the variable', () => {
  const dir = scratch();
  try {
    const r = cli(['declare', '--input', dir.write('host.json', JSON.stringify(hostInput()))]);
    assert.equal(r.code, EXIT.seed);
    assert.equal(r.stdout.length, 0);
    assert.match(r.err, new RegExp(`${SEED_VARIABLE} is not set`));
  } finally {
    dir.cleanup();
  }
});

test('--help lists declare', () => {
  const r = cli(['--help']);
  assert.equal(r.code, EXIT.ok);
  assert.match(r.out, /^ {2}declare {3}--input <file\|->$/m);
});
