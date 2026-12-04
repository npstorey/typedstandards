// Test support, not a test: synthetic declarations for the publisher index's tests
// (typedstandards#188, phase T2 of TS-INDEX). Every key is a fresh seed made at test
// time (as the CLI's `harness.test.ts` `newSeed()` does); no seed is committed. A
// declaration is what the CLI's walk-through serves: produce-core's `buildHostNode`,
// signed, and `buildCommitmentView` with the package inline, naming the key registry
// (`packages/cli/src/view.ts`). Hosts are reserved names.

import { randomBytes } from 'node:crypto';
import {
  ATTESTATION_WITHDRAWS,
  buildAttestationNode,
  buildCommitmentView,
  buildHostNode,
  computeContentHashSha256,
  computeEnvelopeHash,
  LEGACY_JSON_CANONICALIZATION,
  signEnvelopeHash,
  type HostPayload,
} from '@typedstandards/produce-core';

export const SIGNER = { bindingTier: 'organization', identifier: 'org:example-records', displayName: 'Example Records Org' };

export interface Key {
  kid: string;
  seed: Uint8Array;
  publicKey: string;
}

/** A fresh Ed25519 key for one test. Never a real key. */
export function newKey(kid: string): Key {
  const seed = new Uint8Array(randomBytes(32));
  const publicKey = signEnvelopeHash('0'.repeat(64), seed, kid).publicKey;
  return { kid, seed, publicKey };
}

/** A key registry listing `keys`, each with its status, all under `SIGNER`'s identifier. */
export function registry(keys: { key: Key; status?: 'active' | 'deprecated' | 'revoked'; signer?: typeof SIGNER }[]): Record<string, unknown> {
  return {
    keys: keys.map(({ key, status = 'active', signer = SIGNER }) => ({
      kid: key.kid,
      publicKey: key.publicKey,
      status,
      activatedAt: '2026-01-01T00:00:00.000Z',
      deprecatedAt: status === 'deprecated' ? '2026-06-01T00:00:00.000Z' : null,
      revokedAt: status === 'revoked' ? '2026-06-01T00:00:00.000Z' : null,
      signerIdentity: signer,
    })),
  };
}

let counter = 0;
function packageId(): string {
  counter += 1;
  return `a1b2c3d4-0000-4000-8000-${String(counter).padStart(12, '0')}`;
}

export interface Declaration {
  /** The file a host serves at `/.well-known/typed-host.json`. */
  view: Record<string, unknown>;
  nodeId: string;
  key: Key;
}

/** A signed declaration for `origin`, served as the CLI's `view` builds it. */
export function declaration(opts: {
  origin: string;
  key: Key;
  payload?: Partial<HostPayload>;
  createdAt?: string;
  registryUrl?: string | null;
  /** Payload members added after the builder's checks, as another builder could write them. */
  extraFields?: Record<string, unknown>;
}): Declaration {
  const payload: HostPayload = {
    hostIdentifier: opts.origin,
    listIn: ['https://typedstandards.org'],
    displayName: 'Example Records',
    ...opts.payload,
  };
  const built = buildHostNode({
    ...payload,
    packageId: packageId(),
    createdAt: opts.createdAt ?? '2026-12-01T00:00:00.000Z',
    signingKeyId: opts.key.kid,
    signer: SIGNER,
  });
  let node = built.node as unknown as Record<string, unknown> & { type: string; contentHash: unknown; contentCanonicalization: string };
  let nodeId = built.nodeId;
  if (opts.extraFields) {
    // A payload member the builder refuses, hashed as the builder hashes: the
    // node minus `contentHash`, then the envelope hash over the whole node.
    const { contentHash: _drop, ...base } = node;
    const withExtra: Record<string, unknown> = { ...base, ...opts.extraFields };
    const contentHash = { sha256: computeContentHashSha256(withExtra, LEGACY_JSON_CANONICALIZATION) };
    node = { ...withExtra, contentHash } as typeof node;
    nodeId = computeEnvelopeHash(node);
  }
  const signature = signEnvelopeHash(nodeId, opts.key.seed, opts.key.kid);
  const registryUrl = opts.registryUrl === undefined ? `${opts.origin}/.well-known/typed-publisher.json` : opts.registryUrl;
  const view = buildCommitmentView({
    packageHash: nodeId,
    visibility: 'public',
    captureMethod: null,
    contentProfile: null,
    type: node.type,
    signer: SIGNER,
    contentHash: node.contentHash as Record<string, string>,
    contentCanonicalization: node.contentCanonicalization,
    signature: { ...signature },
    lifecycleAttestations: [],
    ...(registryUrl ? { trustRegistryUrl: registryUrl } : { trustRegistryUrl: 'https://placeholder.invalid/' }),
  });
  if (registryUrl === null) delete view.trustRegistryUrl;
  return { view: JSON.parse(JSON.stringify({ ...view, package: node })), nodeId, key: opts.key };
}

/** The same declaration served again with a withdrawal of it, signed by `by`. */
export function withWithdrawal(d: Declaration, by: Key): Record<string, unknown> {
  const { node, nodeId } = buildAttestationNode({
    type: ATTESTATION_WITHDRAWS,
    targetNodeId: d.nodeId,
    reason: 'a stated reason',
    signer: SIGNER,
    packageId: packageId(),
    createdAt: '2026-12-05T00:00:00.000Z',
    signingKeyId: by.kid,
  });
  const signature = signEnvelopeHash(nodeId, by.seed, by.kid);
  const carried = JSON.parse(JSON.stringify({ node, nodeId, signature }));
  return { ...d.view, lifecycleAttestations: [carried] };
}

/** A fetch the test gives: each address's text, and every address asked for. */
export function servedBy(files: Record<string, unknown>): { fetchText: (address: string) => Promise<string | null>; asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    fetchText: async (address) => {
      asked.push(address);
      const body = files[address];
      if (body === undefined) return null;
      return typeof body === 'string' ? body : JSON.stringify(body);
    },
  };
}

/** The two files a host serves: its declaration file and its key registry. */
export function hostFiles(origin: string, view: Record<string, unknown>, reg: Record<string, unknown>): Record<string, unknown> {
  return { [`${origin}/.well-known/typed-host.json`]: view, [`${origin}/.well-known/typed-publisher.json`]: reg };
}
