// The site's reading of check #10 for a record whose package names no signer
// (specification §8.10.1), and of the view's `lifecycle` member (§8.10.4).
//
// Exercised through `verifyResolved`, the code the /verify page runs, in Node. The
// records are verify-core's shared cases (packages/verify-core/src/no-signer-cases.test.ts),
// loaded at run time by path; no fixture file.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import type { CarriedLifecycleNode, TrustRegistry, TrustRegistryProvenance } from '@typedstandards/verify-core';
import { verifyResolved, type Commitment } from './verify-flow.ts';

type Json = Record<string, unknown>;
type Signature = NonNullable<Commitment['signature']>;
interface Case {
  id: string;
  what: string;
  record: { package: Json; packageHash: string; signature: Signature };
  carried: CarriedLifecycleNode;
  document: TrustRegistry;
  status: string;
  declaredStatus: string;
}
interface Key {
  did: string;
}
interface Cases {
  NO_SIGNER_CASES: readonly Case[];
  RECORD_KEY: Key;
  OTHER_KEY: Key;
  RECORD_KID: string;
  OTHER_KID: string;
  attest(key: Key, identifier: string, kid: string | undefined, type?: string, payload?: Json): CarriedLifecycleNode;
}
const CASES = fileURLToPath(new URL('../../../../packages/verify-core/src/no-signer-cases.test.ts', import.meta.url));
const { NO_SIGNER_CASES, RECORD_KEY, OTHER_KEY, RECORD_KID, OTHER_KID, attest } = (await import(CASES)) as Cases;

/** Check #10 as the page reads it. A null `pkg` is a package that is not at hand. */
async function lifecycleOf(
  c: Pick<Case, 'record'>,
  carried: CarriedLifecycleNode[],
  document?: { registry: TrustRegistry; provenance: TrustRegistryProvenance },
  change: Partial<Commitment> = {},
  pkg: Json | null = c.record.package,
) {
  const commitment = {
    protocolVersion: '0.1.0',
    packageHash: c.record.packageHash,
    signature: c.record.signature,
    lifecycleAttestations: carried,
    ...change,
  } as Commitment;
  const { result } = await verifyResolved({
    commitment,
    pkg,
    registry: document?.registry,
    directory: 'not_fetched',
    sources: {
      commitment: { kind: 'inline' },
      pkg: { kind: 'inline' },
      registry: { kind: document?.provenance === 'declared-url' ? 'fetched' : 'inline' },
    },
    ...(document ? { registryProvenance: document.provenance } : {}),
    fullyOffline: true,
  });
  return result.lifecycle;
}

test('a package that names no signer, no key document: each case reads the status §8.10.1 gives', async () => {
  const read: Record<string, string> = {};
  for (const c of NO_SIGNER_CASES) read[c.id] = (await lifecycleOf(c, [c.carried])).status;
  assert.deepEqual(read, Object.fromEntries(NO_SIGNER_CASES.map((c) => [c.id, c.status])));
});

test('a package that names no signer, the document fetched from its declared URL: each case', async () => {
  const read: Record<string, string> = {};
  for (const c of NO_SIGNER_CASES) read[c.id] = (await lifecycleOf(c, [c.carried], { registry: c.document, provenance: 'declared-url' })).status;
  assert.deepEqual(read, Object.fromEntries(NO_SIGNER_CASES.map((c) => [c.id, c.declaredStatus])));
});

test('a document carried in the bundle gives no name: each case reads as with no document', async () => {
  const read: Record<string, string> = {};
  for (const c of NO_SIGNER_CASES) read[c.id] = (await lifecycleOf(c, [c.carried], { registry: c.document, provenance: 'bundle' })).status;
  assert.deepEqual(read, Object.fromEntries(NO_SIGNER_CASES.map((c) => [c.id, c.status])));
});

// --- The view's `lifecycle` member ------------------------------------------------

const FIRST = NO_SIGNER_CASES[0];
const P = 'platform:example-publisher';
const OLD_FIELD = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'an earlier reason' } as const;

test('the lifecycle member gives the status beside carried entries none of which withdraws, reinstates or supersedes', async () => {
  const located = attest(RECORD_KEY, P, RECORD_KID, 'attestation/locatedAt/v1', { url: 'https://records.example.org/a' });
  for (const pkg of [FIRST.record.package, null]) {
    for (const carried of [[], [located]]) {
      const life = await lifecycleOf(FIRST, carried, undefined, { lifecycle: OLD_FIELD }, pkg);
      assert.equal(life.status, 'withdrawn');
      assert.equal(life.source, 'legacy-columns');
      assert.equal(life.withdrawnAt, OLD_FIELD.withdrawnAt);
    }
  }
});

test('the lifecycle member is not read beside an entry that withdraws, reinstates or supersedes the record', async () => {
  const other = attest(OTHER_KEY, P, OTHER_KID);
  const life = await lifecycleOf(FIRST, [other], undefined, { lifecycle: OLD_FIELD });
  assert.equal(life.source, 'attestation-chain');
  assert.equal(life.status, 'active');
});
