// `verify` (typedstandards#125): offline verification of what a host serves. For
// every record the served index lists, verify-core's `verifyRecord` runs over the
// served bundle with the network blocked: the global `fetch` is replaced for the
// run by a stub that throws and counts, and the fetch injected into verify-core
// throws and counts too. Both counts must end at 0.
//
// Derived from the worked example's verify.mjs (b40c30f, :64-110) and its offline
// fetch stub (package/build.mjs, verifyOffline), with the example's own lines left
// out: the file on disk, #11, #12 and #16, and its pending-file and role totals.
//
// A record is ok when:
//   - #1 reads `verified` and #2 `true`: a host serves only what it holds in full;
//   - no check rejects it (verify-core's `rejectingChecks`, the table of specification
//     §9.1.1), and, when a registry is served, #5 reads `active`: host-core built that
//     registry from these records, so any other reading is an inconsistency;
//   - the timestamp and the log proof its view carries, if any, are read by #7 and #8.
//     Both are checked offline. The view's `rekorEntryId` is not given to verify-core,
//     which would fetch that entry from the log, so a view that carries only the id
//     reads #8 as absent;
//   - every carried attestation targets this record, is intact and validly signed;
//   - its status equals the index's, with its withdrawn or superseded fields. The carried
//     attestations give it, with the served registry as the key document (`lifecycleOf`,
//     specification §8.10.1). When no withdraws, reinstates or supersedes among them names
//     the record, verify-core reads the view's `lifecycle` member instead (§8.10.4). When
//     the member states a withdrawal, the record's line says that the status is the host's
//     own statement;
//   - the index's packageHash, createdAt, type and signer are the bundle's, its type
//     as verify-core's resolvePackageType resolves it (a package with no type is
//     content/analysis/v1, spec §8.8.1); the view's copied fields equal its
//     package's; and the view names the index's trustRegistryUrl and carries the
//     served registry.

import {
  rejectingChecks,
  resolvePackageType,
  validateRegistry,
  verifyAttestationNode,
  verifyRecord as coreVerifyRecord,
  type FetchLike,
  type LifecycleResolution,
  type RejectingCheck,
  type TrustRegistry,
  type VerifyInput,
  type VerifyResult,
} from '@typedstandards/verify-core';
import { HostError, isObject, parseJsonFile, sameJson, type FileMap, type JsonObject } from './json.ts';
import { checkCarriedNode, checkLifecycleMember, checkSignature, indexLifecycleOf, lifecycleOf, signerIdentifierOf, type CarriedNode } from './records.ts';
import { INDEX_PATH, REGISTRY_PATH, parseIndex, type HostIndex, type IndexRecord } from './served.ts';

export interface VerifyTotals {
  records: number;
  ok: number;
  failed: number;
  active: number;
  withdrawn: number;
  superseded: number;
}

export interface VerifyReport {
  ok: boolean;
  /** What `typedstandards-host verify` prints, one entry per line. */
  lines: string[];
  totals: VerifyTotals;
  fetch: { global: number; injected: number };
}

export interface VerifyOptions {
  /** verify-core's `verifyRecord`, replaceable so a test can make a check fetch. */
  verifyRecord?: typeof coreVerifyRecord;
}

/** The checks a stricter rule here reads: #1, #2 and #5 in `checkFailures`, #10 in `carriedFailures`. */
const OWN_RULE: ReadonlySet<RejectingCheck['check']> = new Set(['#1', '#2', '#5', '#10']);

/** What a rejecting check prints: its number, field and status, and the reason behind a `failed`. */
function lineOf(r: VerifyResult, c: RejectingCheck): string {
  const reason = c.check === '#7' ? r.rfc3161?.reason : c.check === '#8' ? r.rekorCheck.reason : undefined;
  return `${c.check} ${c.field} ${c.status}${reason ? ` (${reason})` : ''}`;
}

/** The failures verify-core's result shows for a record a host serves, by check number. */
function checkFailures(r: VerifyResult, registryServed: boolean): string[] {
  const rejecting = rejectingChecks(r);
  const out: Array<[number, string]> = rejecting.filter((c) => !OWN_RULE.has(c.check)).map((c) => [Number(c.check.slice(1)), lineOf(r, c)]);
  const integrity = r.envelopeIntegrity.status === 'unavailable' ? `unavailable:${r.envelopeIntegrity.reason ?? 'unfetchable'}` : r.envelopeIntegrity.status;
  if (r.envelopeIntegrity.status !== 'verified') out.push([1, `#1 envelopeIntegrity ${integrity}`]);
  if (r.signatureValid !== true) out.push([2, `#2 signatureValid ${String(r.signatureValid)}`]);
  const trust = r.keyTrust?.status;
  if (rejecting.some((c) => c.check === '#5') || (registryServed && trust !== 'active')) out.push([5, `#5 keyTrust ${String(trust)}`]);
  return out.sort(([a], [b]) => a - b).map(([, line]) => line);
}

type CarriedProofs = Pick<VerifyInput, 'rfc3161Timestamp' | 'rekorInclusionProof' | 'rekorEntryBody'>;

/** A view's text member: a string, or null when the view carries none. */
function carriedText(b: JsonObject, field: string): string | null {
  const v = b[field];
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string') throw new HostError(`${field} must be a string or null`);
  return v;
}

/** The proofs a view carries, as verify-core reads them offline. */
function carriedProofs(b: JsonObject): CarriedProofs {
  return {
    rfc3161Timestamp: carriedText(b, 'rfc3161Timestamp'),
    rekorInclusionProof: b['rekorInclusionProof'] as VerifyInput['rekorInclusionProof'],
    rekorEntryBody: carriedText(b, 'rekorEntryBody'),
  };
}

function carriedFailures(carried: CarriedNode[], packageHash: string): string[] {
  const out: string[] = [];
  carried.forEach((entry, i) => {
    const field = `#10 lifecycleAttestations[${i}]`;
    if (entry.node['targetNodeId'] !== packageHash) {
      out.push(`${field} targets another record`);
      return;
    }
    const verdict = verifyAttestationNode(entry.node, entry.nodeId, entry.signature ?? null);
    if (!verdict.nodeIdMatches) out.push(`${field}.nodeId does not match the node`);
    if (verdict.signatureValid !== true) out.push(`${field}.signature ${String(verdict.signatureValid)}`);
  });
  return out;
}

/** Whether the view's `lifecycle` member gave the status (specification §8.10.4). */
const fromMember = (life: LifecycleResolution): boolean => life.source === 'legacy-columns';

/** What a record's line says when the `lifecycle` member gave its status. */
const HOST_STATEMENT = 'the status is the host\'s own statement, from the view\'s lifecycle member, which no signature covers';

/** What `ok` means, by whether the `lifecycle` member gave any record's status. */
const okLine = (memberRead: boolean): string =>
  `ok: the envelope hash and signature verify, no check reads alarm, the carried attestations${memberRead ? ', or the view\'s lifecycle member where a record\'s line says so,' : ''} give the status the index states, and the view matches its package and the served registry`;

function lifecycleFailures(life: LifecycleResolution, rec: IndexRecord): string[] {
  const gives = fromMember(life) ? 'the view\'s lifecycle member gives' : 'the carried attestations give';
  const read = indexLifecycleOf(life);
  const stated = { status: rec.status, withdrawn: rec.withdrawn, superseded: rec.superseded };
  if (sameJson(read, stated)) return [];
  if (read.status !== rec.status) return [`#10 ${gives} ${read.status}, the index says ${rec.status}`];
  return [`#10 the index's ${rec.status} fields differ from what ${gives}`];
}

const VIEW_COPIES = ['producerProfile', 'type', 'signer', 'contentHash', 'contentCanonicalization'] as const;

function viewFailures(b: JsonObject, pkg: JsonObject, rec: IndexRecord, index: HostIndex, registry: TrustRegistry | undefined): string[] {
  const out: string[] = [];
  const metadata = isObject(pkg['metadata']) ? pkg['metadata'] : {};
  if (b['packageHash'] !== rec.packageHash) out.push('the index\'s packageHash is not the bundle\'s');
  if (metadata['createdAt'] !== rec.createdAt) out.push('the index\'s createdAt is not the package\'s');
  if (resolvePackageType(pkg).type !== rec.type) out.push('the index\'s type is not the package\'s, as verify-core resolves it');
  if (signerIdentifierOf(pkg) !== rec.signer) out.push('the index\'s signer is not the package\'s');
  const differ: string[] = VIEW_COPIES.filter((k) => !sameJson(b[k], pkg[k]));
  if ((b['captureMethod'] ?? null) !== (metadata['captureMethod'] ?? null)) differ.push('captureMethod');
  if (differ.length) out.push(`the view's ${differ.join(', ')} differ from the package's`);
  if (b['trustRegistryUrl'] !== index.trustRegistryUrl) out.push('the view does not name the index\'s trustRegistryUrl');
  if (registry ? !sameJson(b['trustRegistry'], registry) : 'trustRegistry' in b) {
    out.push(registry ? 'the view does not carry the served registry' : 'the view carries a registry the host does not serve');
  }
  return out;
}

/** Where a record's bundle is served, as a key of the served map, or undefined when it is served elsewhere. */
function servedKeyOf(bundle: string, host: string): string | undefined {
  if (/^https?:\/\//i.test(bundle)) return bundle.startsWith(host) ? bundle.slice(host.length) : undefined;
  return bundle;
}

interface RecordResult {
  ok: boolean;
  status: string;
  /** The view's `lifecycle` member gave the status. */
  memberRead: boolean;
  failures: string[];
}

async function verifyOne(
  rec: IndexRecord,
  served: FileMap,
  index: HostIndex,
  registry: TrustRegistry | undefined,
  fetch: FetchLike,
  verify: typeof coreVerifyRecord,
): Promise<RecordResult> {
  const fail = (failures: string[]): RecordResult => ({ ok: false, status: rec.status, memberRead: false, failures });
  const key = servedKeyOf(rec.bundle, index.host);
  if (key === undefined) return fail([`${rec.bundle} is served elsewhere, so it cannot be verified offline here`]);
  const bytes = served.get(key);
  if (bytes === undefined) return fail([`${key} is not served`]);
  let b: unknown;
  try {
    b = parseJsonFile(bytes, key);
  } catch (err) {
    return fail([(err as Error).message]);
  }
  if (!isObject(b) || !isObject(b['package']) || typeof b['packageHash'] !== 'string') return fail([`${key} carries no package and packageHash`]);
  let carried: CarriedNode[];
  let signature;
  let proofs: CarriedProofs;
  let lifecycle: VerifyInput['lifecycle'];
  try {
    signature = checkSignature(b['signature'], `${key}: signature`);
    const list = b['lifecycleAttestations'] ?? [];
    if (!Array.isArray(list)) throw new HostError(`${key}: lifecycleAttestations must be an array`);
    carried = list.map((c, i) => checkCarriedNode(c, `${key}: lifecycleAttestations[${i}]`));
    proofs = carriedProofs(b);
    lifecycle = checkLifecycleMember(b['lifecycle']);
  } catch (err) {
    return fail([(err as Error).message]);
  }
  const pkg = b['package'];
  const packageHash = b['packageHash'];
  const life = lifecycleOf(carried, packageHash, pkg, signature, registry);
  const result = await verify(
    { package: JSON.parse(JSON.stringify(pkg)) as JsonObject, packageHash, signature, lifecycle, ...proofs },
    { registry, ...(registry ? { registryProvenance: 'declared-url' as const } : {}), fetch, lifecycleResolution: life },
  );
  const failures = [
    ...checkFailures(result, registry !== undefined),
    ...carriedFailures(carried, packageHash),
    ...lifecycleFailures(result.lifecycle, rec),
    ...viewFailures(b, pkg, rec, index, registry),
  ];
  return { ok: failures.length === 0, status: result.lifecycle.status, memberRead: fromMember(result.lifecycle), failures };
}

function registryOf(served: FileMap, index: HostIndex): { registry?: TrustRegistry; failure?: string; line: string } {
  const bytes = served.get(REGISTRY_PATH);
  if (index.trustRegistryUrl === undefined) {
    if (bytes !== undefined) return { failure: 'registry', line: `registry: ${REGISTRY_PATH} is served, but ${INDEX_PATH} names no trustRegistryUrl` };
    return { line: `registry: none served; ${INDEX_PATH} names no trustRegistryUrl` };
  }
  if (index.trustRegistryUrl !== `${index.host}${REGISTRY_PATH}`) {
    return { failure: 'registry', line: `registry: ${INDEX_PATH} names ${index.trustRegistryUrl}, not ${index.host}${REGISTRY_PATH}, so the served copy is not what a verifier fetches` };
  }
  if (bytes === undefined) return { failure: 'registry', line: `registry: ${INDEX_PATH} names ${index.trustRegistryUrl}, and ${REGISTRY_PATH} is not served` };
  let parsed: unknown;
  try {
    parsed = parseJsonFile(bytes, REGISTRY_PATH);
  } catch (err) {
    return { failure: 'registry', line: `registry: ${(err as Error).message}` };
  }
  const registry = validateRegistry(parsed);
  if (!registry) return { failure: 'registry', line: `registry: ${REGISTRY_PATH} does not validate under verify-core` };
  return { registry, line: `registry: ${REGISTRY_PATH} validates, and each record's key reads active in it (#5)` };
}

/**
 * Verify every record the served index lists, offline. `served` holds the served
 * directory's files at host-core's paths: `records.json`, the registry, and the
 * bundles. Throws `HostError` when the index is missing or malformed.
 */
export async function verifyServed(served: FileMap, options: VerifyOptions = {}): Promise<VerifyReport> {
  const indexBytes = served.get(INDEX_PATH);
  if (indexBytes === undefined) throw new HostError(`${INDEX_PATH} is not served; run build first`);
  const index = parseIndex(parseJsonFile(indexBytes, INDEX_PATH));
  const verify = options.verifyRecord ?? coreVerifyRecord;
  const n = index.records.length;
  const lines = [
    `typedstandards-host verify: ${INDEX_PATH} lists ${n} record${n === 1 ? '' : 's'}, each verified offline by @typedstandards/verify-core with the network blocked`,
  ];
  const recordLines: string[] = [];
  let memberRead = false;
  const totals: VerifyTotals = { records: n, ok: 0, failed: 0, active: 0, withdrawn: 0, superseded: 0 };
  const counts = { global: 0, injected: 0 };
  const failed = new Set<string>();
  const reg = registryOf(served, index);
  if (reg.failure) failed.add(reg.failure);

  const injected: FetchLike = async (url) => {
    counts.injected += 1;
    throw new Error(`network blocked: ${url}`);
  };
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: unknown) => {
    counts.global += 1;
    throw new Error(`network blocked: ${String(input)}`);
  }) as typeof globalThis.fetch;
  try {
    for (const rec of index.records) {
      const r = await verifyOne(rec, served, index, reg.registry, injected, verify);
      if (r.ok) totals.ok += 1;
      else {
        totals.failed += 1;
        failed.add('records');
      }
      if (r.status === 'active' || r.status === 'withdrawn' || r.status === 'superseded') totals[r.status] += 1;
      memberRead ||= r.memberRead;
      const says = r.memberRead ? [...r.failures, HOST_STATEMENT] : r.failures;
      recordLines.push(`  ${r.ok ? 'ok  ' : 'FAIL'}  ${r.status.padEnd(10)} ${rec.name}${says.length ? `: ${says.join('; ')}` : ''}`);
    }
  } finally {
    globalThis.fetch = realFetch;
  }

  lines.push(
    okLine(memberRead),
    ...recordLines,
    `records: ${n} listed, ${totals.ok} ok, ${totals.failed} failed; active ${totals.active}, withdrawn ${totals.withdrawn}, superseded ${totals.superseded}`,
  );
  lines.push(reg.line);
  lines.push(`network: global fetch calls ${counts.global}; injected fetch calls ${counts.injected}`);
  if (counts.global !== 0 || counts.injected !== 0) failed.add('network');
  const order = ['records', 'registry', 'network'].filter((f) => failed.has(f));
  lines.push(order.length === 0 ? 'result: all checks passed' : `result: FAILED (${order.join(', ')})`);
  return { ok: order.length === 0, lines, totals, fetch: counts };
}
