// Reading and checking the commands' JSON inputs (typedstandards#109 G0 D3).
//
// produce-core's `buildEnvelope` copies only the input keys it names, and rebuilds
// `queries[]`, `cost` and `skillMetadata` key by key, so an unknown key there is
// dropped from what is signed with no error (envelope.ts:279-345 at 0bb0527). The
// CLI refuses such a key instead of signing without it. The field tables below are
// checked against produce-core's input types at compile time, in both directions.

import {
  ATTESTATION_CONTRADICTS,
  ATTESTATION_CORROBORATES,
  ATTESTATION_REINSTATES,
  ATTESTATION_REVISES,
  ATTESTATION_SUPERSEDES,
  ATTESTATION_WITHDRAWS,
  CONTENT_HOST,
  isBlobRef,
  type AttestationInput,
  type EnvelopeCost,
  type EnvelopeInput,
  type EnvelopeQuery,
  type HostInput,
  type SkillMetadata,
  type VcsRef,
} from '@typedstandards/produce-core';
import { parseStrictJson, RepeatedMemberNameError } from '@typedstandards/verify-core';
import { usageError } from './errors.ts';
import type { Io } from './io.ts';

type Kind = 'string' | 'number' | 'boolean' | 'object' | 'array' | 'string|BlobRef' | 'string|object';

const ENVELOPE_FIELDS = {
  packageId: 'string',
  createdAt: 'string',
  signingKeyId: 'string',
  prompt: 'string',
  promptVisibility: 'string',
  queries: 'array',
  dataSources: 'array',
  cost: 'object',
  skillMetadata: 'object',
  output: 'string|BlobRef',
  trace: 'object',
  summary: 'string',
  captureMethod: 'string',
  contentProfile: 'string',
  producerProfile: 'string',
  type: 'string',
  signer: 'object',
  vcsRef: 'object',
  contentCanonicalization: 'string',
  provenance: 'object',
  extensions: 'object',
} as const satisfies Record<keyof EnvelopeInput, Kind>;

const QUERY_FIELDS = {
  tool: 'string',
  operationType: 'string',
  arguments: 'object',
  datasetId: 'string',
  portal: 'string',
  duration_ms: 'number',
  resultRows: 'number',
  resultColumns: 'number',
  failed: 'boolean',
  failureKind: 'string',
} as const satisfies Record<keyof EnvelopeQuery, Kind>;

const COST_FIELDS = {
  promptTokens: 'number',
  completionTokens: 'number',
  totalTokens: 'number',
  model: 'string',
  durationMs: 'number',
} as const satisfies Record<keyof EnvelopeCost, Kind>;

const SKILL_METADATA_FIELDS = {
  systemPromptHash: 'string',
  mcpServerUrl: 'string',
  skillText: 'string|BlobRef',
} as const satisfies Record<keyof SkillMetadata, Kind>;

// hub ADR-0016's shape (typedstandards#113 G0 D7).
const VCS_REF_FIELDS = {
  repoUrl: 'string',
  commitSha: 'string',
  path: 'string',
  ref: 'string',
} as const satisfies Record<keyof VcsRef, Kind>;

const WITHDRAW_FIELDS = {
  packageId: 'string',
  createdAt: 'string',
  signingKeyId: 'string',
  type: 'string',
  targetNodeId: 'string',
  signer: 'object',
  reason: 'string',
  effectiveAt: 'string',
} as const satisfies Partial<Record<keyof AttestationInput, Kind>>;

// `attest` (typedstandards#113 G0 D10 as corrected): the fields every sub-type
// takes, and each sub-type's §8.12.1 payload, with its required fields.
const ATTEST_COMMON_FIELDS = {
  packageId: 'string',
  createdAt: 'string',
  signingKeyId: 'string',
  type: 'string',
  targetNodeId: 'string',
  signer: 'object',
} as const satisfies Partial<Record<keyof AttestationInput, Kind>>;

const SUCCESSOR_PAYLOAD = { fields: { successorNodeId: 'string' }, required: ['successorNodeId'] } as const;
const REINSTATES_PAYLOAD = { fields: { priorWithdrawalNodeId: 'string', reason: 'string' }, required: ['priorWithdrawalNodeId'] } as const;
const CLAIM_PAYLOAD = { fields: { scope: 'string', reasoning: 'string|object' }, required: ['scope'] } as const;

/** The sub-types `attest` signs, and each one's payload (spec §8.12.1). */
export const ATTEST_PAYLOADS = {
  [ATTESTATION_SUPERSEDES]: SUCCESSOR_PAYLOAD,
  [ATTESTATION_REVISES]: SUCCESSOR_PAYLOAD,
  [ATTESTATION_REINSTATES]: REINSTATES_PAYLOAD,
  [ATTESTATION_CORROBORATES]: CLAIM_PAYLOAD,
  [ATTESTATION_CONTRADICTS]: CLAIM_PAYLOAD,
} as const satisfies Record<string, { fields: Partial<Record<keyof AttestationInput, Kind>>; required: readonly (keyof AttestationInput)[] }>;

export type AttestType = keyof typeof ATTEST_PAYLOADS;

// Reserved until the spec defines its role check (typedstandards#113 G0 D1).
const ATTESTATION_ENDORSES = 'attestation/endorses/v1';

// A JSON object: not null, not an array.
export type JsonObject = Record<string, unknown>;

export function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasKind(value: unknown, kind: Kind): boolean {
  switch (kind) {
    case 'string':
      return typeof value === 'string';
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'object':
      return isObject(value);
    case 'array':
      return Array.isArray(value);
    case 'string|BlobRef':
      return typeof value === 'string' || isBlobRef(value);
    case 'string|object':
      return typeof value === 'string' || isObject(value);
  }
}

const KIND_WORDS: Record<Kind, string> = {
  string: 'a string',
  number: 'a finite number',
  boolean: 'true or false',
  object: 'an object',
  array: 'an array',
  'string|BlobRef': 'a string or a BlobRef',
  'string|object': 'a string or an object',
};

/** Refuse a key the table does not name, a value of the wrong kind (null included), and a missing required key. */
function checkFields(
  value: JsonObject,
  fields: Readonly<Record<string, Kind>>,
  required: readonly string[],
  where: string,
  what: string,
): void {
  for (const [key, v] of Object.entries(value)) {
    const kind = fields[key];
    if (kind === undefined) {
      throw usageError(`${where}${key} is not a field of ${what}, so it would not be signed; remove it`);
    }
    if (!hasKind(v, kind)) throw usageError(`${where}${key} must be ${KIND_WORDS[kind]}`);
  }
  for (const key of required) {
    if (!(key in value)) throw usageError(`${where}${key} is required`);
  }
}

function checkSigner(signer: JsonObject, where: string): void {
  for (const key of ['bindingTier', 'displayName']) {
    if (typeof signer[key] !== 'string') throw usageError(`${where}signer.${key} must be a string`);
  }
  for (const key of ['identifier', 'verifiedAt']) {
    if (key in signer && typeof signer[key] !== 'string') throw usageError(`${where}signer.${key} must be a string`);
  }
}

/** Check an envelope input; `outputFromFile` when `--output-file` supplies `output`. */
export function checkEnvelopeInput(value: unknown, outputFromFile: boolean): JsonObject {
  if (!isObject(value)) throw usageError('the input must be a JSON object: the envelope input produce-core\'s buildEnvelope takes');
  const required = ['prompt', 'promptVisibility', 'queries', 'dataSources', 'cost', 'skillMetadata', 'trace'];
  checkFields(value, ENVELOPE_FIELDS, outputFromFile ? required : [...required, 'output'], '', 'the envelope input');
  if (outputFromFile && 'output' in value) {
    throw usageError('the input has an output and --output-file supplies another; give one');
  }
  if (value['promptVisibility'] !== 'full_text' && value['promptVisibility'] !== 'hash_only') {
    throw usageError('promptVisibility must be "full_text" or "hash_only"');
  }
  (value['queries'] as unknown[]).forEach((q, i) => {
    if (!isObject(q)) throw usageError(`queries[${i}] must be an object`);
    checkFields(q, QUERY_FIELDS, ['tool', 'operationType', 'arguments'], `queries[${i}].`, 'a query');
  });
  (value['dataSources'] as unknown[]).forEach((d, i) => {
    if (!isObject(d)) throw usageError(`dataSources[${i}] must be an object`);
  });
  checkFields(value['cost'] as JsonObject, COST_FIELDS, ['model'], 'cost.', 'cost');
  checkFields(value['skillMetadata'] as JsonObject, SKILL_METADATA_FIELDS, [], 'skillMetadata.', 'skillMetadata');
  if ('signer' in value) checkSigner(value['signer'] as JsonObject, '');
  if ('vcsRef' in value) checkVcsRef(value);
  return value;
}

/**
 * `vcsRef` (typedstandards#113 G0 D7): hub ADR-0016's shape, signed verbatim on a
 * v0.1 envelope. produce-core refuses it on a legacy input; the CLI says so first,
 * by the rule's name.
 */
function checkVcsRef(value: JsonObject): void {
  if (!('type' in value)) {
    throw usageError(
      'vcsRef is signed on v0.1 envelopes only, and the input has no type, so it would be signed on the legacy chain ' +
        '(spec §8.2, hub ADR-0016). Give a type, or omit vcsRef',
    );
  }
  const vcsRef = value['vcsRef'] as JsonObject;
  checkFields(vcsRef, VCS_REF_FIELDS, ['repoUrl', 'commitSha'], 'vcsRef.', 'vcsRef');
  for (const key of ['repoUrl', 'commitSha']) {
    if ((vcsRef[key] as string).trim() === '') throw usageError(`vcsRef.${key} must not be empty`);
  }
}

// `declare` (hub ADR-0040): the members a content/host/v1 input may carry, checked
// against produce-core's HostInput at compile time in both directions, plus `type`.
// The payload's own rules (spec §8.15.1) are produce-core's `buildHostNode`'s, which
// refuses by a HostNodeError; the CLI checks the members around them.
const DECLARE_MEMBERS = {
  packageId: true,
  createdAt: true,
  signingKeyId: true,
  signer: true,
  type: true,
  hostIdentifier: true,
  claimTypesServed: true,
  filterPolicy: true,
  governance: true,
  retention: true,
  requiresAdversarialEvalOnPublication: true,
  listIn: true,
  displayName: true,
  recordsList: true,
} as const satisfies Record<keyof HostInput | 'type', true>;

/**
 * Check a `declare` input: a member outside the declaration's is refused by name,
 * `signer` is required and checked as for `withdraw`, `type` when present is
 * content/host/v1, and `packageId`, `createdAt` and `signingKeyId` are strings when
 * present. The payload fields go to produce-core as given.
 */
export function checkDeclareInput(value: unknown): JsonObject {
  if (!isObject(value)) {
    throw usageError('the input must be a JSON object naming hostIdentifier, signer and the optional fields of a content/host/v1 declaration');
  }
  for (const key of Object.keys(value)) {
    if (!Object.hasOwn(DECLARE_MEMBERS, key)) {
      throw usageError(`${key} is not a field of a content/host/v1 declaration (spec §8.15.1), so it would not be signed; remove it`);
    }
  }
  if ('type' in value && value['type'] !== CONTENT_HOST) {
    throw usageError(`type must be ${CONTENT_HOST} when present; declare signs nothing else`);
  }
  for (const key of ['packageId', 'createdAt', 'signingKeyId']) {
    if (key in value && typeof value[key] !== 'string') throw usageError(`${key} must be a string`);
  }
  if (!('signer' in value)) throw usageError('signer is required');
  if (!isObject(value['signer'])) throw usageError('signer must be an object');
  checkSigner(value['signer'], '');
  return value;
}

/** Check a withdrawal input: the fields of an attestation/withdraws/v1 produce-core takes. */
export function checkWithdrawInput(value: unknown): JsonObject {
  if (!isObject(value)) throw usageError('the input must be a JSON object naming targetNodeId, reason and signer');
  checkFields(value, WITHDRAW_FIELDS, ['targetNodeId', 'reason', 'signer'], '', 'a withdrawal');
  if ('type' in value && value['type'] !== ATTESTATION_WITHDRAWS) {
    throw usageError(`type must be ${ATTESTATION_WITHDRAWS} when present; withdraw signs nothing else`);
  }
  if (!/^[0-9a-f]{64}$/.test(value['targetNodeId'] as string)) {
    throw usageError('targetNodeId must be a record\'s envelope hash: 64 lowercase hex characters');
  }
  if ((value['reason'] as string).trim() === '') throw usageError('reason must not be empty');
  checkSigner(value['signer'] as JsonObject, '');
  return value;
}

const HEX_64 = /^[0-9a-f]{64}$/;

/**
 * Check an `attest` input (typedstandards#113 G0 D10 as corrected): `type`, one of
 * `ATTEST_PAYLOADS`; `targetNodeId` and `signer`, checked as `withdraw` checks them;
 * that type's §8.12.1 payload; and `packageId`, `createdAt` and `signingKeyId`,
 * optional. A key not in the type's list is refused by name.
 */
export function checkAttestInput(value: unknown): JsonObject & { type: AttestType } {
  const types = Object.keys(ATTEST_PAYLOADS).join(', ');
  if (!isObject(value)) throw usageError(`the input must be a JSON object naming type (${types}), targetNodeId, signer and that type's payload`);
  if (!('type' in value)) throw usageError(`type is required: one of ${types}`);
  const type = value['type'];
  if (typeof type !== 'string') throw usageError('type must be a string');
  if (type === ATTESTATION_WITHDRAWS) throw usageError(`${ATTESTATION_WITHDRAWS} is signed by withdraw, not attest`);
  if (type === ATTESTATION_ENDORSES) {
    throw usageError(`${ATTESTATION_ENDORSES} stays reserved until the spec defines its role check (typedstandards#113 G0 D1); attest does not sign it`);
  }
  if (!Object.hasOwn(ATTEST_PAYLOADS, type)) throw usageError(`type ${type} is not one attest signs: one of ${types}`);
  const payload = ATTEST_PAYLOADS[type as AttestType];
  checkFields(value, { ...ATTEST_COMMON_FIELDS, ...payload.fields }, ['targetNodeId', 'signer', ...payload.required], '', type);
  if (!HEX_64.test(value['targetNodeId'] as string)) {
    throw usageError('targetNodeId must be a record\'s envelope hash: 64 lowercase hex characters');
  }
  if ('successorNodeId' in value && !HEX_64.test(value['successorNodeId'] as string)) {
    throw usageError('successorNodeId must be the successor record\'s envelope hash: 64 lowercase hex characters');
  }
  if ('priorWithdrawalNodeId' in value && !HEX_64.test(value['priorWithdrawalNodeId'] as string)) {
    throw usageError('priorWithdrawalNodeId must be the withdrawal\'s nodeId: 64 lowercase hex characters');
  }
  if ('reason' in value && (value['reason'] as string).trim() === '') throw usageError('reason must not be empty');
  if ('scope' in value && (value['scope'] as string).trim() === '') throw usageError('scope must not be empty');
  checkSigner(value['signer'] as JsonObject, '');
  return value as JsonObject & { type: AttestType };
}

/** A file's bytes, or a usage error naming the flag. */
export function readBytes(io: Io, path: string, flag: string): Uint8Array {
  try {
    return io.readFile(path);
  } catch (err) {
    throw usageError(`${flag} ${path} cannot be read: ${(err as Error).message}`);
  }
}

/**
 * A JSON file's value, or a usage error naming the flag. The text must be I-JSON
 * (RFC 7493; specification §8.2): one that repeats a member name within an object
 * is refused, whatever the file is. A record's would verify under the occurrence
 * `JSON.parse` keeps, and a producer input's would be signed with the others
 * dropped (typedstandards#145).
 */
export function readJson(io: Io, path: string, flag: string): unknown {
  const bytes = readBytes(io, path, flag);
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw usageError(`${flag} ${path} is not UTF-8 text`);
  }
  try {
    return parseStrictJson(text);
  } catch (err) {
    if (err instanceof RepeatedMemberNameError) {
      throw usageError(
        `${flag} ${path} is not I-JSON (RFC 7493): the member name ${JSON.stringify(err.memberName)} is repeated in the object at JSON Pointer ${JSON.stringify(err.pointer)}`,
      );
    }
    throw usageError(`${flag} ${path} is not JSON: ${(err as Error).message}`);
  }
}
