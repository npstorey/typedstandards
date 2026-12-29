// Offline verification, and the `verify` command (typedstandards#109 G0 D3).
//
// One function verifies a record for all three commands that need it: `sign`
// checks its own result with it before printing, `view` checks the record it is
// asked to serve, and `verify` reports it. verify-core's `verifyRecord` runs the
// checks with the offline fetcher and no trust registry; the lifecycle comes from
// the carried attestations through `verifyLifecycleChain`, matched against the signer
// `lifecycleTargetOf` gives. A trust registry the file carries is read after them, and
// only to refuse a record (carried-registry.ts).
//
// `verify` also reads the commitment view a host serves (typedstandards#166):
// produce-core's `buildCommitmentView` with the host's additions. Its RFC 3161 token
// and log inclusion proof go to verify-core, which checks them offline (#7, #8).
// Its log entry id does not: checking that entry's hash against the record needs
// the log, so `verify` reports it as not checked. The view's `lifecycle` member gives
// the status when the view carries no `withdraws`, `reinstates` or `supersedes` that
// names the record (spec §8.10.4), and `verify` then says that no signature covers it.
// What else a host adds, the trust registry excepted, is its own unsigned statement,
// accepted and not read.
//
// `verify` also reads one attestation on its own, as `withdraw` and `attest` print it
// (typedstandards#120), through verify-core's `checkAttestationNode`. It holds no target
// record, so it names the target, and the authorization the target would settle, as not
// checked: on stderr, and in the JSON, which carries `notChecked` for this input only.

import {
  PROFILE_CAPTURE_VOCAB,
  checkAttestationNode,
  isBlobRef,
  isKeyDerivedIdentifier,
  lifecycleTargetOf,
  provedTimeOf,
  sha256Hex,
  verifyLifecycleChain,
  verifyRecord,
  type BlobRef,
  type BlobRefField,
  type CaptureMethodVocabCheck,
  type CommitmentLifecycleState,
  type LifecycleResolution,
  type CarriedInclusionProof,
  type CarriedRekorTime,
  type VerifyResult,
  type VerifySignatureEnvelope,
} from '@typedstandards/verify-core';
import { readCarriedRegistry } from './carried-registry.ts';
import { EXIT, usageError } from './errors.ts';
import { isObject, readBytes, readJson, type JsonObject } from './input.ts';
import type { Io } from './io.ts';
import { offlineFetch } from './offline.ts';
import { attestationReadings, readingsOf, type CarriedNode, type Reading } from './readings.ts';

export interface Verdict {
  /** No check reads `alarm`. */
  ok: boolean;
  /** The recomputed envelope hash (check #13). */
  nodeId: string | null;
  failures: Reading[];
  attention: Reading[];
  checks: VerifyResult;
  lifecycle: LifecycleResolution;
  /** URLs a check asked for and the offline fetcher refused: not checked. */
  refused: string[];
  /** What the record carried that offline verification does not check. */
  notChecked: string[];
  /** What a trust registry carried in the file says, and what that does to the verdict;
   *  a log time that is not proved; and a status that is the host's own statement. */
  notes: string[];
}

/** A commitment view's proofs, as verify-core takes them (checks #7 and #8). */
export interface CarriedProofsInput {
  rfc3161Timestamp?: string;
  rekorInclusionProof?: CarriedInclusionProof;
  rekorEntryBody?: string;
  /** The log's time, its signature over it, and the entry's place in the whole log. */
  rekorIntegratedTime?: CarriedRekorTime['rekorIntegratedTime'];
  rekorSignedEntryTimestamp?: CarriedRekorTime['rekorSignedEntryTimestamp'];
  rekorLogIndex?: CarriedRekorTime['rekorLogIndex'];
}

export interface RecordToVerify {
  package: JsonObject;
  packageHash: string;
  signature: VerifySignatureEnvelope;
  carried: CarriedNode[];
  /** Local bytes for BlobRef URLs, served by the offline fetcher. */
  local?: ReadonlyMap<string, Uint8Array>;
  /** The proofs a host-served view carries, passed to verify-core as they are. */
  proofs?: CarriedProofsInput;
  /** The view's transparency-log entry id, which is not checked offline. */
  rekorEntryId?: string;
  /** The trust registry the view carries, as it is; it can only refuse the record. */
  trustRegistry?: unknown;
  /** The view's `lifecycle` member: the host's own statement of the status. */
  lifecycle?: CommitmentLifecycleState;
}

/**
 * Check #15 (spec §9.2) on a `metadata.captureMethod` that is present: an empty string,
 * or a value that is not a string, is in no profile's vocabulary. An absent or null
 * label, and a profile that cannot be resolved, keep verify-core's reading.
 */
function captureMethodCheck(pkg: JsonObject, check: CaptureMethodVocabCheck | null): CaptureMethodVocabCheck | null {
  const metadata = pkg['metadata'];
  const value = isObject(metadata) ? metadata['captureMethod'] : undefined;
  if (check?.status !== 'no_capture_method' || value === undefined || value === null) return check;
  return Object.hasOwn(PROFILE_CAPTURE_VOCAB, check.profileType) ? { ...check, status: 'captureMethod_unknown' } : check;
}

export async function verifyOffline(io: Io, record: RecordToVerify): Promise<Verdict> {
  const offline = offlineFetch(record.local);
  // A carried attestation moves status only when its key is bound to the signer it
  // names; the record's own signing key is what verify holds to bind it.
  const target = lifecycleTargetOf(record);
  const lifecycleResolution =
    record.carried.length > 0
      ? verifyLifecycleChain(record.carried, record.packageHash, target.signerIdentifier, { targetPublicKey: target.publicKey })
      : undefined;
  const verified = await (io.verifyRecord ?? verifyRecord)(
    { package: record.package, packageHash: record.packageHash, signature: record.signature, lifecycle: record.lifecycle, ...record.proofs },
    { registry: undefined, fetch: offline.fetch, ...(lifecycleResolution ? { lifecycleResolution } : {}) },
  );
  // A log time that is not proved refuses nothing by itself, so it is said here.
  const { status, reason, fields = [] } = verified.rekorTime;
  const logTime = status === 'not_proved' ? [`the log's time in the file is not a proved time, so it is not used: ${[reason, ...fields].join(' ')}`] : [];
  const hostStatus =
    verified.lifecycle.source === 'legacy-columns'
      ? [`the lifecycle status ${verified.lifecycle.status} is the host's own statement, from the view's lifecycle member; no signature covers it`]
      : [];
  const { notes, ...refusals } =
    record.trustRegistry === undefined
      ? { notes: [] }
      : readCarriedRegistry(record.trustRegistry, {
          package: record.package,
          signature: record.signature,
          signedBefore: provedTimeOf(verified),
        });
  const checks: VerifyResult = { ...verified, captureMethodVocab: captureMethodCheck(record.package, verified.captureMethodVocab), ...refusals };
  const readings = readingsOf(
    checks,
    record.carried,
    record.packageHash,
    target,
    { rekorEntryCarried: !!record.rekorEntryId },
  );
  const failures = readings.filter((r) => r.tier === 'alarm');
  return {
    ok: failures.length === 0,
    nodeId: checks.nodeId,
    failures,
    attention: readings.filter((r) => r.tier === 'attention'),
    checks,
    lifecycle: checks.lifecycle,
    refused: offline.refused,
    notChecked: record.rekorEntryId ? [`the log's copy of entry ${record.rekorEntryId}`] : [],
    notes: [...logTime, ...hostStatus, ...notes],
  };
}

const describe = (r: Reading) => `${r.check} ${r.field}: ${r.status} (${r.tier})`;

/** Print what a verdict found that is not plain success, on stderr. */
export function reportVerdict(io: Io, command: string, verdict: Pick<Verdict, 'failures' | 'attention' | 'refused' | 'notChecked' | 'notes'>): void {
  for (const r of [...verdict.failures, ...verdict.attention]) io.stderr(`typedstandards ${command}: ${describe(r)}\n`);
  for (const note of verdict.notes) io.stderr(`typedstandards ${command}: ${note}\n`);
  for (const url of new Set(verdict.refused)) io.stderr(`typedstandards ${command}: not checked offline: ${url}\n`);
  for (const what of verdict.notChecked) io.stderr(`typedstandards ${command}: not checked offline: ${what}\n`);
}

export function failureSummary(verdict: Verdict): string {
  return verdict.failures.map(describe).join('; ') || 'no alarm, but the record did not read as verified';
}

// ---------------------------------------------------------------------------
// What `sign`, `withdraw` and `view` print, read back

const HEX_64 = /^[0-9a-f]{64}$/;

export function checkSignature(value: unknown, where: string): VerifySignatureEnvelope {
  if (!isObject(value) || typeof value['signature'] !== 'string' || typeof value['publicKey'] !== 'string') {
    throw usageError(`${where} must be an object with a signature and a publicKey string`);
  }
  for (const key of ['algorithm', 'kid']) {
    // A null `kid` says the envelope has none (spec §8.3.1). A null `algorithm` has no meaning there.
    if (key === 'kid' && value[key] === null) continue;
    if (key in value && typeof value[key] !== 'string') throw usageError(`${where}.${key} must be a string`);
  }
  return value as unknown as VerifySignatureEnvelope;
}

function exactKeys(value: JsonObject, keys: readonly string[], what: string): void {
  const extra = Object.keys(value).filter((k) => !keys.includes(k));
  if (extra.length) throw usageError(`${extra.join(', ')}: not part of ${what}`);
  const missing = keys.filter((k) => !(k in value));
  if (missing.length) throw usageError(`${what} is missing ${missing.join(', ')}`);
}

/** `sign`'s output: `{package, envelopeHash, signature}`. */
export function checkSignedDocument(value: unknown, flag: string): { package: JsonObject; envelopeHash: string; signature: VerifySignatureEnvelope } {
  if (!isObject(value)) throw usageError(`${flag} must be what sign prints: {package, envelopeHash, signature}`);
  exactKeys(value, ['package', 'envelopeHash', 'signature'], `${flag}, which sign prints`);
  if (!isObject(value['package'])) throw usageError(`${flag}: package must be an object`);
  if (typeof value['envelopeHash'] !== 'string' || !HEX_64.test(value['envelopeHash'])) {
    throw usageError(`${flag}: envelopeHash must be 64 lowercase hex characters`);
  }
  return {
    package: value['package'],
    envelopeHash: value['envelopeHash'],
    signature: checkSignature(value['signature'], `${flag}: signature`),
  };
}

/** A signed attestation node, `{node, nodeId, signature}`: what `withdraw` and `attest`
 *  print, or another tool's in that shape. The type is not read here; `view` refuses three. */
export function checkCarriedNode(value: unknown, where: string): CarriedNode {
  if (!isObject(value)) throw usageError(`${where} must be a signed attestation node: {node, nodeId, signature}`);
  exactKeys(value, ['node', 'nodeId', 'signature'], `${where} (a signed attestation node: {node, nodeId, signature})`);
  if (!isObject(value['node'])) throw usageError(`${where}: node must be an object`);
  if (typeof value['nodeId'] !== 'string') throw usageError(`${where}: nodeId must be a string`);
  checkSignature(value['signature'], `${where}: signature`);
  return value as unknown as CarriedNode;
}

// The keys of a commitment view: first those `view` can emit (buildCommitmentView's,
// from the inputs view passes it, plus the inline package), then those
// buildCommitmentView emits from inputs a host passes it, the prior-era name of
// `protocolVersion`, and the registry copy a host serves beside an inline package.
const VIEW_KEYS = [
  'protocolVersion',
  'packageHash',
  'packageUrl',
  'visibility',
  'captureMethod',
  'contentProfile',
  'producerProfile',
  'type',
  'signer',
  'contentHash',
  'contentCanonicalization',
  'signature',
  'lifecycle',
  'lifecycleAttestations',
  'trustRegistryUrl',
  'subjectTitle',
  'subjectSummary',
  'package',
  'signerIdentity',
  'rfc3161Timestamp',
  'rekorEntryId',
  'rekorInclusionProof',
  'rekorEntryBody',
  'rekorIntegratedTime',
  'rekorSignedEntryTimestamp',
  'rekorLogIndex',
  'trustRegistryUrlLegacy',
  'evidenceProtocolVersion',
  'trustRegistry',
];

// The flags a host adds to a carried attestation: its unsigned statement that it
// holds a timestamp or a log entry for the node. Accepted, and removed before the
// node is read, so nothing reports them.
const HOST_ATTESTATION_FLAGS = ['hasTimestamp', 'hasRekor'];

function withoutHostFlags(value: unknown, where: string): unknown {
  if (!isObject(value)) return value;
  const node: JsonObject = {};
  for (const [key, flag] of Object.entries(value)) {
    if (!HOST_ATTESTATION_FLAGS.includes(key)) node[key] = flag;
    else if (typeof flag !== 'boolean') throw usageError(`${where}.${key} must be a boolean`);
  }
  return node;
}

/** A view's text member; undefined when it is missing or null (spec §9.2 checks #7 and #8). */
function optionalString(value: JsonObject, key: string): string | undefined {
  if (value[key] === undefined || value[key] === null) return undefined;
  if (typeof value[key] !== 'string') throw usageError(`--input: ${key} must be a string`);
  return value[key];
}

const LOG_TIME_FIELDS = ['rekorIntegratedTime', 'rekorSignedEntryTimestamp', 'rekorLogIndex'] as const;

/** A commitment view's proofs and log entry id; each key is passed on only when present. */
function viewProofs(value: JsonObject): { proofs: CarriedProofsInput; rekorEntryId?: string } {
  const proofs: CarriedProofsInput = {};
  const rfc3161Timestamp = optionalString(value, 'rfc3161Timestamp');
  if (rfc3161Timestamp !== undefined) proofs.rfc3161Timestamp = rfc3161Timestamp;
  // The proof is carried as JSON text or as that JSON object; verify-core reads
  // either, and tells an incomplete one from one that does not hold.
  const proof = value['rekorInclusionProof'];
  if (typeof proof === 'string' || isObject(proof)) proofs.rekorInclusionProof = proof;
  else if (proof !== undefined && proof !== null) throw usageError('--input: rekorInclusionProof must be a string or a JSON object');
  const rekorEntryBody = optionalString(value, 'rekorEntryBody');
  if (rekorEntryBody !== undefined) proofs.rekorEntryBody = rekorEntryBody;
  // Passed as they are: verify-core says which is missing or not of its type, and a log
  // time that is not proved refuses nothing.
  for (const name of LOG_TIME_FIELDS) if (value[name] !== undefined) Object.assign(proofs, { [name]: value[name] });
  const rekorEntryId = optionalString(value, 'rekorEntryId');
  return { proofs, ...(rekorEntryId !== undefined ? { rekorEntryId } : {}) };
}

// The members of a view's `lifecycle` that verify-core reads (spec §8.10.4).
const LIFECYCLE_STATE_FIELDS = ['withdrawnAt', 'withdrawnReason', 'reinstatedAt', 'reinstatedReason'];

/** A commitment view's `lifecycle` member; undefined when it is missing or null. */
function viewLifecycle(value: JsonObject): CommitmentLifecycleState | undefined {
  const lifecycle = value['lifecycle'];
  if (lifecycle === undefined || lifecycle === null) return undefined;
  if (!isObject(lifecycle)) throw usageError('--input: lifecycle must be an object');
  for (const key of LIFECYCLE_STATE_FIELDS) {
    const field = lifecycle[key];
    if (field !== undefined && field !== null && typeof field !== 'string') throw usageError(`--input: lifecycle.${key} must be a string`);
  }
  return lifecycle as unknown as CommitmentLifecycleState;
}

// verify-core's BlobRef fields (checks.ts BLOB_REF_FIELDS, not exported).
const BLOB_REF_FIELDS = { output: true, trace: true, 'skillMetadata.skillText': true } satisfies Record<BlobRefField, true>;

function blobRefsOf(pkg: JsonObject): BlobRef[] {
  return Object.keys(BLOB_REF_FIELDS).flatMap((path) => {
    let current: unknown = pkg;
    for (const segment of path.split('.')) current = isObject(current) ? current[segment] : undefined;
    return isBlobRef(current) ? [current] : [];
  });
}

/**
 * Pair `--blob` files with the record's BlobRefs: by SHA-256 first; then, when
 * exactly one file and one reference are left, with each other, so a changed
 * file reads as a mismatch rather than as unmatched. Anything else is refused.
 */
export function pairBlobs(io: Io, paths: readonly string[], pkg: JsonObject): Map<string, Uint8Array> {
  const refs = blobRefsOf(pkg);
  const files = paths.map((path) => ({ path, bytes: readBytes(io, path, '--blob') }));
  const local = new Map<string, Uint8Array>();
  const unmatchedRefs = refs.filter((ref) => {
    const file = files.find((f) => `blob:sha256:${sha256Hex(f.bytes)}` === ref.ref);
    if (file) local.set(ref.url, file.bytes);
    return !file;
  });
  const unmatchedFiles = files.filter((f) => !refs.some((ref) => ref.ref === `blob:sha256:${sha256Hex(f.bytes)}`));
  if (unmatchedFiles.length === 1 && unmatchedRefs.length === 1) {
    local.set(unmatchedRefs[0].url, unmatchedFiles[0].bytes);
  } else if (unmatchedFiles.length > 0) {
    throw usageError(
      `--blob ${unmatchedFiles.map((f) => f.path).join(', ')}: matches no BlobRef in the record, and cannot be paired with one`,
    );
  }
  return local;
}

export const VERIFY_OPTIONS = {
  input: { type: 'string' },
  package: { type: 'string' },
  blob: { type: 'string', multiple: true },
  json: { type: 'boolean' },
} as const;

export interface VerifyValues {
  input?: string;
  package?: string;
  blob?: string[];
  json?: boolean;
}

const documentFailures = (failures: readonly Reading[]) => failures.map(({ check, field, status }) => ({ check, field, status }));

/** `verify` of one attestation, with no target record (typedstandards#120). */
function verifyAttestation(values: VerifyValues, value: JsonObject, io: Io): { document: JsonObject; code: number } {
  const carried = checkCarriedNode(value, '--input');
  const type = carried.node['type'];
  if (typeof type !== 'string' || !type.startsWith('attestation/')) {
    throw usageError('--input: node.type must be an attestation type (attestation/...); a record is verified as sign or view prints it');
  }
  if (values.package !== undefined) throw usageError('--package: the input is one attestation, which has no package');
  if (values.blob !== undefined) throw usageError('--blob: the input is one attestation, which references no file');
  const check = checkAttestationNode(carried);

  const signer = carried.node['signer'];
  const signerId = isObject(signer) && typeof signer['identifier'] === 'string' ? signer['identifier'] : '';
  const readings = attestationReadings(check, signerId);
  const failures = readings.filter((r) => r.tier === 'alarm');
  // Settled without the target only for a type any signer may make: the key is bound,
  // or the identifier is a did:key, which nothing but derivation binds.
  const settled =
    check.status === 'authorized' || check.status === 'binding_tier_off_ladder' || (check.status === 'key_unbound' && isKeyDerivedIdentifier(signerId));
  const target = carried.node['targetNodeId'];
  const notChecked = [
    `the target record${typeof target === 'string' ? ` ${target}` : ''}`,
    ...(settled ? [] : ['whether the signer was allowed to make this attestation']),
  ];
  reportVerdict(io, 'verify', { failures, attention: readings.filter((r) => r.tier === 'attention'), refused: [], notChecked, notes: [] });
  const ok = failures.length === 0;
  return {
    document: { ok, nodeId: check.nodeId, failures: documentFailures(failures), notChecked, ...(values.json ? { checks: check } : {}) },
    code: ok ? EXIT.ok : EXIT.verificationFailed,
  };
}

/** `verify`: offline verification of what `sign` or `view` printed, of the commitment view a host serves, or of one attestation. */
export async function verifyCommand(values: VerifyValues, io: Io): Promise<{ document: JsonObject; code: number }> {
  if (values.input === undefined) throw usageError('--input is required: a file sign, view, withdraw or attest printed or a host served, or - for standard input');
  if (values.input === '-' && values.package === '-') throw usageError('--input and --package cannot both read standard input');
  const value = readJson(io, values.input, '--input');
  if (!isObject(value)) throw usageError('--input must be a JSON object: what sign prints, a commitment view or one attestation');
  let record: RecordToVerify;
  if ('envelopeHash' in value) {
    if (values.package !== undefined) throw usageError('--package: the input is what sign prints, which carries its package');
    const signed = checkSignedDocument(value, '--input');
    record = { package: signed.package, packageHash: signed.envelopeHash, signature: signed.signature, carried: [] };
  } else if ('packageHash' in value) {
    const extra = Object.keys(value).filter((k) => !VIEW_KEYS.includes(k));
    if (extra.length) throw usageError(`--input: ${extra.join(', ')}: not part of a commitment view (what view prints or a host serves)`);
    let pkg = value['package'];
    if (values.package !== undefined) {
      if ('package' in value) throw usageError('--package: the view already carries a package');
      pkg = readJson(io, values.package, '--package');
      if (!isObject(pkg)) throw usageError('--package must be a package: a JSON object');
    }
    if (!isObject(pkg)) {
      throw usageError('--input: the view carries no package, and verify runs offline: include it as package, or name its file with --package');
    }
    if (typeof value['packageHash'] !== 'string') throw usageError('--input: packageHash must be a string');
    const carriedValue = value['lifecycleAttestations'] ?? [];
    if (!Array.isArray(carriedValue)) throw usageError('--input: lifecycleAttestations must be an array');
    record = {
      package: pkg,
      packageHash: value['packageHash'],
      signature: checkSignature(value['signature'], '--input: signature'),
      carried: carriedValue.map((c, i) => {
        const where = `--input: lifecycleAttestations[${i}]`;
        return checkCarriedNode(withoutHostFlags(c, where), where);
      }),
      ...viewProofs(value),
      // `null` is a view that carries none.
      trustRegistry: value['trustRegistry'] ?? undefined,
      lifecycle: viewLifecycle(value),
    };
  } else if ('node' in value || 'nodeId' in value) {
    return verifyAttestation(values, value, io);
  } else {
    throw usageError(
      '--input must be what sign prints ({package, envelopeHash, signature}), a commitment view with packageHash (what view prints or a host serves), ' +
        'or one attestation as withdraw and attest print it ({node, nodeId, signature})',
    );
  }
  record.local = pairBlobs(io, values.blob ?? [], record.package);
  const verdict = await verifyOffline(io, record);
  reportVerdict(io, 'verify', verdict);
  const document: JsonObject = {
    ok: verdict.ok,
    nodeId: verdict.nodeId,
    failures: documentFailures(verdict.failures),
    ...(values.json ? { checks: verdict.checks, lifecycle: verdict.lifecycle } : {}),
  };
  return { document, code: verdict.ok ? EXIT.ok : EXIT.verificationFailed };
}
