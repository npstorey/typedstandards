// Host node builder (spec §8.15, hub ADR-0040) — format-neutral, I/O-free,
// deterministic.
//
// A `content/host/v1` node is a host's signed declaration of its own identity:
// the structural primitive (`metadata`, `type`, `signer`,
// `contentCanonicalization`, `contentHash`) plus the §8.15.1 payload fields at
// the canonical-JSON top level. It carries no `targetNodeId` and no `output`. It
// is built in `buildLayoutNode`'s form: the content hash under legacy-json/v1
// over the node minus `contentHash`, spread on last, and the nodeId the RFC 8785
// JCS envelope hash, both from verify-core.
//
// The builder refuses a payload that does not meet the §8.15.1 table before it
// is signed (§8.15.2): verify-core runs no payload check on a host node
// (§8.15.6, ADR-0040 §G), so the field types are checked here, at runtime.
// Only `hostIdentifier` is required (ADR-0040 §A). An address field
// (`filterPolicy`, `governance`, `recordsList`) is a string, and its form is not
// checked: the table gives it no other rule, and an index links one only when
// it is an `https` URL (§8.15.4). The listing rules of §8.15.4 are an index's,
// not the builder's: a declaration without `listIn` or `displayName` is valid.
//
// Determinism inputs (`packageId`, `createdAt`, `signingKeyId`) and the signer
// are caller-supplied — no RNG, no clock in the core.

// The URI is defined once in verify-core, which registers it for check #12;
// imported for the builder body and re-exported so a producer needs a single
// import.
import {
  CONTENT_HOST,
  LEGACY_JSON_CANONICALIZATION,
  computeContentHashSha256,
  computeEnvelopeHash,
  type SignerIdentity,
} from '@typedstandards/verify-core';

export { CONTENT_HOST };

const PACKAGE_SCHEMA_VERSION = '0.1.0';

/** `requiresAdversarialEvalOnPublication` in its object form (§8.15.1, hub
 *  ADR-0015): whether a conforming evaluation is required, a score floor, and
 *  an evaluator binding-tier floor; `null` sets no floor on that axis. */
export interface HostEvalRequirement {
  required: boolean;
  minOverallScore: number | null;
  minEvaluatorBindingTier: string | null;
}

/** The §8.15.1 payload fields, in the order the node carries them. Only
 *  `hostIdentifier` is required. */
export interface HostPayload {
  /** The host's identity: an `https` origin in the form §8.15.1 gives. */
  hostIdentifier: string;
  /** The `type` values of the nodes the host serves. */
  claimTypesServed?: string[];
  /** The address of the host's filter policy. */
  filterPolicy?: string;
  /** The address of the host's governance and accountability documentation. */
  governance?: string;
  /** How long the host keeps what it serves: `"indefinite"`, or a duration. */
  retention?: string;
  /** Whether the host refuses to serve a publication attestation that has no
   *  conforming `attestation/evaluates/v1` for the same target. */
  requiresAdversarialEvalOnPublication?: boolean | HostEvalRequirement;
  /** The indexes the host asks to be listed in, each named by its origin in
   *  the form `hostIdentifier` takes; non-empty when present. */
  listIn?: string[];
  /** The name the host writes for an index to show; non-empty when present.
   *  Not the envelope's `signer.displayName`. */
  displayName?: string;
  /** The address of the host's list of its records. */
  recordsList?: string;
}

/**
 * A `content/host/v1` node (spec §8.15.2). `contentHash` is typed optional only
 * so the builder can compute it from the base object (a hash cannot include
 * itself); it is always present on a built node.
 */
export interface HostNode extends HostPayload {
  metadata: {
    schemaVersion: string;
    packageId: string;
    createdAt: string;
    signingKeyId: string;
  };
  /** Always `content/host/v1`. */
  type: string;
  /** Envelope-side identity claim (spec §8.1.1, §8.5): the host, signing with
   *  a key from its own trust registry (§8.3.3). */
  signer: SignerIdentity;
  /** Always legacy-json/v1 (the whole-node-minus-contentHash rule). */
  contentCanonicalization: string;
  /** Multihash digest set fingerprinting the node (spec §8.2). */
  contentHash?: Record<string, string>;
}

export interface HostInput extends HostPayload {
  /** Deterministic envelope identity — caller-supplied (no RNG in the core). */
  packageId: string;
  /** Envelope timestamp (ISO 8601) — caller-supplied (no clock in the core). */
  createdAt: string;
  /** Key identifier recorded in `metadata.signingKeyId` — caller-supplied. */
  signingKeyId: string;
  signer: SignerIdentity;
}

/**
 * The error `buildHostNode` throws when the payload does not meet the §8.15.1
 * table. `name` is `HostNodeError`, `field` names the input member the rule
 * is about (`listIn[1]`, `requiresAdversarialEvalOnPublication.required`), and
 * the message starts `buildHostNode:`.
 */
export class HostNodeError extends Error {
  readonly field: string;
  constructor(field: string, rule: string) {
    super(`buildHostNode: ${rule}`);
    this.name = 'HostNodeError';
    this.field = field;
  }
}

// The §8.15.1 table's fields, in table order: the order the node carries them.
const PAYLOAD_MEMBERS: readonly (keyof HostPayload)[] = [
  'hostIdentifier',
  'claimTypesServed',
  'filterPolicy',
  'governance',
  'retention',
  'requiresAdversarialEvalOnPublication',
  'listIn',
  'displayName',
  'recordsList',
];
const INPUT_MEMBERS: readonly string[] = [
  'packageId',
  'createdAt',
  'signingKeyId',
  'signer',
  ...PAYLOAD_MEMBERS,
];
const EVAL_MEMBERS: readonly string[] = ['required', 'minOverallScore', 'minEvaluatorBindingTier'];

function refuse(field: string, rule: string): never {
  throw new HostNodeError(field, rule);
}

function requirePresent(value: unknown, field: string): void {
  if (value === undefined) refuse(field, `${field} is required`);
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== 'string') refuse(field, `${field} must be a string`);
  return value;
}

/**
 * The §8.15.1 form of an `https` origin: `https://`, the host's name in lower
 * case (an internationalized name in its ASCII form), then `:` and the port
 * only when it is not 443; no path, query, fragment, user information or
 * trailing `/`. That is exactly the string the WHATWG URL parser gives as the
 * `origin` of an `https` URL, so a value is in the form when it parses and its
 * origin is the value itself. A value that is not gets a reason, and, when it
 * parses as an `https` URL, the origin it was likely meant to be.
 */
function originRule(value: string): string | undefined {
  if (!value.startsWith('https://')) return 'must start with https://';
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'is not a URL';
  }
  if (url.protocol !== 'https:') return 'must start with https://';
  if (url.origin === value) return undefined;
  return `is not in origin form (lower case, ASCII, no default port, no path, query, fragment, user information or trailing /); its origin is ${url.origin}`;
}

function requireOrigin(value: unknown, field: string): string {
  const text = requireString(value, field);
  const reason = originRule(text);
  if (reason !== undefined) {
    refuse(field, `${field} must be an https origin in the §8.15.1 form, and ${JSON.stringify(text)} ${reason}`);
  }
  return text;
}

/** An array of strings, copied. Every index is read, so a sparse array's hole
 *  reads as a non-string entry rather than being skipped. */
function requireStringArray(
  value: unknown,
  field: string,
  nonEmpty: boolean,
  entry: (v: unknown, f: string) => string = requireString,
): string[] {
  if (!Array.isArray(value)) refuse(field, `${field} must be an array of strings`);
  if (nonEmpty && value.length === 0) refuse(field, `${field} must not be empty`);
  const out: string[] = [];
  for (let i = 0; i < value.length; i++) out.push(entry(value[i], `${field}[${i}]`));
  return out;
}

function checkEvalRequirement(value: unknown): boolean | HostEvalRequirement {
  const field = 'requiresAdversarialEvalOnPublication';
  if (typeof value === 'boolean') return value;
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    refuse(field, `${field} must be a boolean or an object`);
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!EVAL_MEMBERS.includes(key)) refuse(`${field}.${key}`, `${field} has a member outside §8.15.1: "${key}"`);
  }
  const required = obj['required'];
  requirePresent(required, `${field}.required`);
  if (typeof required !== 'boolean') refuse(`${field}.required`, `${field}.required must be a boolean`);
  const score = obj['minOverallScore'];
  requirePresent(score, `${field}.minOverallScore`);
  if (score !== null && (typeof score !== 'number' || !Number.isFinite(score))) {
    refuse(`${field}.minOverallScore`, `${field}.minOverallScore must be a finite number or null`);
  }
  const tier = obj['minEvaluatorBindingTier'];
  requirePresent(tier, `${field}.minEvaluatorBindingTier`);
  if (tier !== null && typeof tier !== 'string') {
    refuse(`${field}.minEvaluatorBindingTier`, `${field}.minEvaluatorBindingTier must be a string or null`);
  }
  return { required, minOverallScore: score as number | null, minEvaluatorBindingTier: tier as string | null };
}

/** Check the payload against the §8.15.1 table and return a copy of the fields
 *  present, in the table's member order. Values are kept as supplied. */
function checkPayload(input: HostInput): HostPayload {
  const raw = input as unknown as Record<string, unknown>;
  for (const key of Object.keys(raw)) {
    if (!INPUT_MEMBERS.includes(key)) refuse(key, `input has a member outside §8.15.1: "${key}"`);
  }

  requirePresent(raw['hostIdentifier'], 'hostIdentifier');
  const out: HostPayload = { hostIdentifier: requireOrigin(raw['hostIdentifier'], 'hostIdentifier') };

  // An optional field given as `undefined` is absent, as JSON would carry it.
  const has = (key: keyof HostPayload) => raw[key] !== undefined;
  if (has('claimTypesServed')) out.claimTypesServed = requireStringArray(raw['claimTypesServed'], 'claimTypesServed', false);
  if (has('filterPolicy')) out.filterPolicy = requireString(raw['filterPolicy'], 'filterPolicy');
  if (has('governance')) out.governance = requireString(raw['governance'], 'governance');
  if (has('retention')) out.retention = requireString(raw['retention'], 'retention');
  if (has('requiresAdversarialEvalOnPublication')) {
    out.requiresAdversarialEvalOnPublication = checkEvalRequirement(raw['requiresAdversarialEvalOnPublication']);
  }
  if (has('listIn')) out.listIn = requireStringArray(raw['listIn'], 'listIn', true, requireOrigin);
  if (has('displayName')) {
    const name = requireString(raw['displayName'], 'displayName');
    if (name.length === 0) refuse('displayName', 'displayName must not be empty');
    out.displayName = name;
  }
  if (has('recordsList')) out.recordsList = requireString(raw['recordsList'], 'recordsList');
  return out;
}

/**
 * Build an unsigned `content/host/v1` node and its nodeId.
 *
 * Throws a `HostNodeError` (message `buildHostNode: …`) when the payload does
 * not meet the §8.15.1 table: `hostIdentifier` missing or not an `https` origin
 * in the §8.15.1 form; an optional field of the wrong type; an empty `listIn`,
 * or an entry of it that is not an `https` origin in that form; an empty
 * `displayName`; a `requiresAdversarialEvalOnPublication` object with a member
 * missing, of the wrong type, or outside the table; or an input member the
 * table does not name, `targetNodeId`, `output` and `type` among them.
 *
 * The node is the structural primitive, then the payload fields present, in
 * the table's order, then `contentHash` under legacy-json/v1 over the node
 * minus `contentHash`; the nodeId is the RFC 8785 JCS envelope hash. Signing,
 * timestamping and storage are caller steps. An unsigned node is a complete,
 * first-class result.
 */
export function buildHostNode(input: HostInput): { node: HostNode; nodeId: string } {
  const payload = checkPayload(input);

  const base: Record<string, unknown> = {
    metadata: {
      schemaVersion: PACKAGE_SCHEMA_VERSION,
      packageId: input.packageId,
      createdAt: input.createdAt,
      signingKeyId: input.signingKeyId,
    },
    type: CONTENT_HOST,
    signer: input.signer,
    contentCanonicalization: LEGACY_JSON_CANONICALIZATION,
  };
  // The fields present, in table order; an absent one is omitted, never null.
  for (const key of PAYLOAD_MEMBERS) {
    if (payload[key] !== undefined) base[key] = payload[key];
  }

  const contentHash = {
    sha256: computeContentHashSha256(base, LEGACY_JSON_CANONICALIZATION),
  };
  const node = { ...base, contentHash } as unknown as HostNode;
  const nodeId = computeEnvelopeHash(node as unknown as Record<string, unknown>);

  return { node, nodeId };
}
