// `declare` (hub ADR-0040; spec §8.15): a host's declaration of its own identity,
// a `content/host/v1` node built by produce-core's `buildHostNode` and signed on
// the same key path as `sign`, verified offline before anything is printed.
//
// It prints `{package, envelopeHash, signature}`, the shape `sign` prints, so
// `view --signed` builds the file a host serves at `/.well-known/typed-host.json`
// (ADR-0040 §C) and `verify` reads either. A withdrawal of a declaration is
// `withdraw`'s, as for any record (ADR-0040 §F).

import {
  CONTENT_HOST,
  HostNodeError,
  buildHostNode,
  deriveKeyDerivedIdentifierFromKey,
  signEnvelopeHash,
  type HostInput,
} from '@typedstandards/produce-core';
import { CliError, EXIT, usageError } from './errors.ts';
import { checkDeclareInput, readJson, type JsonObject } from './input.ts';
import type { Io } from './io.ts';
import { readSeed } from './seed.ts';
import { checkSignedDocument, failureSummary, reportVerdict, verifyOffline } from './verify.ts';

export const DECLARE_OPTIONS = {
  input: { type: 'string' },
} as const;

export interface DeclareValues {
  input?: string;
}

export async function declareCommand(values: DeclareValues, io: Io): Promise<JsonObject> {
  if (values.input === undefined) {
    throw usageError('--input is required: hostIdentifier, signer and the optional fields of a content/host/v1 declaration as JSON, or - for standard input');
  }
  const input = checkDeclareInput(readJson(io, values.input, '--input'));
  for (const key of ['packageId', 'createdAt', 'signingKeyId']) {
    if (input[key] === '') throw usageError(`${key} must not be empty; omit it to have it filled`);
  }
  // `type` may be given, and is content/host/v1 (checked above); buildHostNode sets it.
  const { type: _type, ...fields } = input;

  const seed = readSeed(io.env);
  let printed: JsonObject;
  try {
    // Filled from the seed only when absent, as for `sign`.
    const identifier = deriveKeyDerivedIdentifierFromKey(seed);
    const signer = fields['signer'] as JsonObject;
    const filled = {
      ...fields,
      packageId: fields['packageId'] ?? io.uuid(),
      createdAt: fields['createdAt'] ?? io.now().toISOString(),
      signingKeyId: fields['signingKeyId'] ?? identifier,
      signer: 'identifier' in signer ? signer : { ...signer, identifier },
    } as unknown as HostInput;
    let built: ReturnType<typeof buildHostNode>;
    try {
      built = buildHostNode(filled);
    } catch (err) {
      if (err instanceof HostNodeError) throw usageError(`produce-core could not build the declaration: ${err.message}`);
      throw err;
    }
    const signature = signEnvelopeHash(built.nodeId, seed, filled.signingKeyId);
    printed = JSON.parse(JSON.stringify({ package: built.node, envelopeHash: built.nodeId, signature })) as JsonObject;
  } finally {
    seed.fill(0);
  }

  // What is printed is what is verified, as for `sign`; and check #12 reads the
  // record as the type it declares.
  const signed = checkSignedDocument(printed, 'the signed declaration');
  const verdict = await verifyOffline(io, { package: signed.package, packageHash: signed.envelopeHash, signature: signed.signature, carried: [] });
  const verified =
    verdict.ok &&
    verdict.checks.envelopeIntegrity.status === 'verified' &&
    verdict.checks.signatureValid === true &&
    verdict.nodeId === signed.envelopeHash &&
    verdict.checks.typeResolution?.status === 'ok' &&
    verdict.checks.typeResolution.type === CONTENT_HOST;
  reportVerdict(io, 'declare', verdict);
  if (!verified) {
    throw new CliError(EXIT.verificationFailed, `the signed declaration did not verify offline, so nothing was printed: ${failureSummary(verdict)}`);
  }
  return printed;
}
