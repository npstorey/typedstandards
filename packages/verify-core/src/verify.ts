// Portable verification orchestrator (spec §9.2) — browser-safe.
//
// `verifyRecord` runs the §9.2 check suite over an already-resolved package +
// its proofs, returning one structured verdict. It is the SINGLE orchestration
// both consumers run: the civicaitools.org server route (which injects its
// `fetch`, its loaded trust registry, and — to preserve its current output — its
// server-deeper lifecycle resolution from the signed attestation chain), and the
// future typedstandards.org browser client (WS3), which injects `window.fetch`
// and resolves the registry + lifecycle STATE from the WS1 commitment sidecar.
// One implementation ⇒ a tampered package fails identically in both; the parity
// test pins this.
//
// `VerifyInput` is shaped to align field-for-field with the WS1 commitment
// sidecar (`buildCommitmentView`) so WS3 can wire sidecar → verifyRecord with
// no glue. The server route adapts its DB row to the same shape.
//
// The entry point was named `verifyEvidence` before the 2026-08-19 vocabulary
// settlement (spec Appendix J, migration class `alias-and-deprecate`). That
// name is still exported, still the same function object, and still works;
// see the deprecated alias at the bottom of this file.
//
// Check depth: fully client-side for #1/#2/#3/#4/#5/#6/#9/#12/#13/#14/#15/#16; #7 (RFC
// 3161) is PRESENCE (`hasTimestamp`) AND, when a token is present, cryptographic TSA
// verification against the pinned FreeTSA anchor (civic-ai-tools-website#119 P2a —
// ECDSA-P384 over the signed TSTInfo, message-imprint match, genTime-in-validity);
// #8 (Rekor) is hash-PARITY AND, when an inclusion proof is available (carried for
// offline, or on the fetched entry), cryptographic Merkle inclusion against the
// pinned log key (#119 P1); lifecycle STATE for #10 unless the caller supplies a
// deeper resolution. Remaining deeper crypto: TSA full cert-chain #7 (#119 P2b),
// independent lifecycle-chain #10 (#119 P3).

import { envelopeKid } from './absent.ts';
import { recomputePackageHash } from './checks.ts';
import { evaluateSignature, type SignatureFailReason } from './signature.ts';
import { verifyRekorEntry, type RekorVerifyResult } from './rekor.ts';
import { type CarriedInclusionProof, type RekorInclusionResult } from './rekor-inclusion.ts';
import { readRekorInclusion, rekorCheckOf, type RekorCheck } from './rekor-binding.ts';
import { provedTimeOf, readRekorTime, rekorTimeOf, type CarriedRekorTime, type RekorTimeCheck } from './rekor-time.ts';
import { verifyRfc3161Timestamp, type Rfc3161VerifyResult } from './rfc3161.ts';
import type { KeyTrustResult, TrustRegistry, TrustRegistryProvenance } from './trust-registry.ts';
import { evaluateKeyTrust } from './key-trust.ts';
import {
  resolveContentCanonicalization,
  verifyContentHashWithFetch,
  resolvePackageType,
  checkSignerIdentity,
  checkSigningKeyIdConsistency,
  checkCaptureMethodVocab,
  checkContentProfile,
  checkSystemPrompt,
  verifyPackageBlobRefs,
  type ContentCanonicalizationResolution,
  type ContentHashCheck,
  type TypeResolution,
  type SignerIdentityCheck,
  type SigningKeyIdConsistencyCheck,
  type CaptureMethodVocabCheck,
  type ContentProfileCheck,
  type SystemPromptCheck,
  type BlobRefVerification,
} from './checks.ts';
import { LIFECYCLE_STATUS_ATTESTATION_TYPES } from './attestation.ts';
import {
  resolveLifecycleFromLegacyColumns,
  type LifecycleResolution,
} from './lifecycle.ts';
import type { FetchLike } from './types.ts';

/** The parsed signature envelope (`buildCommitmentView`'s `signature`). */
export interface VerifySignatureEnvelope {
  signature: string;
  publicKey: string;
  algorithm?: string;
  kid?: string;
}

/**
 * Why a package's content was unavailable for envelope recomputation (#1).
 *   - `private` — the commitment OMITTED the content location: a creator-only /
 *     unlisted record whose bytes are private by design. Integrity is N/A, never a
 *     failure; the public commitment (signature, key, timestamp, transparency log)
 *     is still fully verifiable.
 *   - `unfetchable` — a location WAS present but its bytes could not be retrieved
 *     (404 / network). An availability problem, surfaced as unconfirmed rather than
 *     altered.
 */
export type ContentUnavailableReason = 'private' | 'unfetchable';

/**
 * Tri-state envelope integrity (#1). Replaces the boolean `hashMatch` lens, which
 * collapsed "content unavailable" onto `false` — so a private (content-redacted)
 * record read as tampered.
 *   - `verified`    — bytes present; the recomputed hash matches the signed hash.
 *   - `altered`     — bytes present; the hash MISMATCHES. Real tampering.
 *   - `unavailable` — no bytes to recompute from; `reason` says whether the content
 *                     was private by design or merely unfetchable.
 * `hashMatch` is retained UNCHANGED for back-compat (it is `false` in BOTH the
 * `altered` and `unavailable` cases); a consumer that must not conflate tampering
 * with unavailability reads THIS field.
 */
export interface EnvelopeIntegrityResult {
  status: 'verified' | 'altered' | 'unavailable';
  /** Present only when `status === 'unavailable'`. */
  reason?: ContentUnavailableReason;
}

/** Lifecycle STATE as carried by the WS1 sidecar (`CommitmentLifecycle`): the host's
 *  own statement, which no signature covers (specification §8.10.4). The
 *  STATE path (`resolveLifecycleFromLegacyColumns`) reads only the withdrawal and
 *  reinstatement columns, so a sidecar's `superseded` never reaches #10 without
 *  the signed chain. */
export interface CommitmentLifecycleState {
  status: 'active' | 'withdrawn' | 'superseded';
  withdrawnAt?: string;
  withdrawnReason?: string;
  reinstatedAt?: string;
  reinstatedReason?: string;
  /** When the record was superseded (the latest counting `supersedes`). */
  supersededAt?: string;
  /** The superseding record's nodeId. */
  successorNodeId?: string;
}

/**
 * Everything `verifyRecord` needs, aligned to the WS1 commitment sidecar +
 * the package JSON the sidecar's `packageUrl` resolves to.
 */
export interface VerifyInput extends CarriedRekorTime {
  /** The canonical package JSON (the signed envelope). Null when the content is
   *  unavailable — its bytes were not fetched, so envelope integrity (#1) cannot be
   *  recomputed and the package-derived checks report null. `contentUnavailableReason`
   *  says WHY it is null (private-by-design vs. unfetchable); the two read very
   *  differently and must not be conflated with tampering. */
  package: Record<string, unknown> | null;
  /** The claimed envelope hash (`sidecar.packageHash` / `basePackageHash`). */
  packageHash: string;
  /** The parsed signature envelope (`sidecar.signature`). */
  signature?: VerifySignatureEnvelope | null;
  /** Set by the server route when a present signature COLUMN failed to parse
   *  (a corrupt row): the signature is "present but invalid" → `signatureValid`
   *  is `false` (not `null`) and `hasSigning` is `true`, matching the route's
   *  long-standing try/catch behavior. Normal callers (and the WS3 sidecar,
   *  which carries an already-parsed object) never set this. */
  signatureMalformed?: boolean;
  /** RFC 3161 token (presence only — #7). */
  rfc3161Timestamp?: string | null;
  /** Rekor entry id (#8 hash-parity, needs a fetcher). */
  rekorEntryId?: string | null;
  /** Carried Rekor inclusion proof (#8 deep, civic-ai-tools-website#119). When
   *  supplied with `rekorEntryBody`, Merkle inclusion is verified OFFLINE against
   *  the pinned log key — no fetch, no civicaitools.org dependency. Pass the value as
   *  the view carries it, JSON text or an object: `rekorCheck` tells an incomplete
   *  proof from one that does not hold. */
  rekorInclusionProof?: CarriedInclusionProof | null;
  /** The Rekor entry's canonical leaf bytes (its base64 `body`), carried so the
   *  inclusion proof can be folded offline (D2). */
  rekorEntryBody?: string | null;
  /** Lifecycle STATE from the sidecar (#10 state-depth). Read when
   *  `deps.lifecycleResolution` holds no `withdraws`, `reinstates` or `supersedes` that
   *  names the record, one that does not verify included (specification §8.10.4), and
   *  states no status of its own; or when no resolution is supplied. */
  lifecycle?: CommitmentLifecycleState | null;
  /** Legacy external SHA-256 for the pre-v0.1 content-hash relabel. Defaults to
   *  `packageHash` (they coincide for pre-v0.1 packages). */
  legacyExternalHash?: string;
  /** When `package` is null, why: `private` (the commitment redacted the content
   *  location — a sealed/committed record) or `unfetchable` (a location was present
   *  but its bytes could not be retrieved). Drives the `unavailable` reason on
   *  `envelopeIntegrity`. Ignored when `package` is non-null. Absent ⇒ the
   *  conservative `unfetchable` (a null package with no stated reason is treated as
   *  an unconfirmed availability problem, never silently as a by-design redaction). */
  contentUnavailableReason?: ContentUnavailableReason;
}

export interface VerifyDeps {
  /** Parsed trust registry (server: loaded; browser: fetched from the sidecar's
   *  `trustRegistryUrl`). */
  registry: TrustRegistry | undefined;
  /** Where `registry` came from (hub ADR-0030 §4 rule 3): `declared-url` when
   *  it was fetched from the view's declared `trustRegistryUrl`, `bundle` when
   *  it was carried in the bundle. Read only for a signer whose identifier is
   *  key-derived; absent is treated as `bundle`. */
  registryProvenance?: TrustRegistryProvenance;
  /** Injected fetcher for #8 / #9, and for #4 under raw-bytes/v1 when `output`
   *  is a BlobRef. Defaults to `globalThis.fetch`. */
  fetch?: FetchLike;
  /** Optional server-deeper lifecycle resolution (the signed attestation chain).
   *  When provided it is surfaced verbatim, except that `input.lifecycle` gives the
   *  status, with source `legacy-columns`, when it states a withdrawal and no
   *  `withdraws`, `reinstates` or `supersedes` in the resolution names the record
   *  (specification §8.10.4); what the resolution reports of the carried entries is
   *  kept. A resolution that states a status itself is always surfaced verbatim: one
   *  that is not `active`, that has a `withdrawnAt`, `reinstatedAt` or `supersededAt`,
   *  or whose source is `legacy-columns`. When omitted, #10 is derived at STATE depth
   *  from `input.lifecycle`. */
  lifecycleResolution?: LifecycleResolution;
}

/** The structured verdict. Fields mirror the server route's response so the route
 *  can surface them directly. */
export interface VerifyResult {
  hashMatch: boolean;
  /** Tri-state envelope integrity (#1) — the corrected lens consumers SHOULD render
   *  instead of branching on `hashMatch`, which cannot express "content unavailable,
   *  so integrity is N/A" and reads it as tampering. See `EnvelopeIntegrityResult`. */
  envelopeIntegrity: EnvelopeIntegrityResult;
  recomputedHash: string | null;
  /** = recomputedHash (check #13 nodeId). */
  nodeId: string | null;
  signatureValid: boolean | null;
  /** Why check #2 failed (specification §8.3.1). Present only when `signatureValid` is false. */
  signatureFailReason?: SignatureFailReason;
  /** The signing kid, when the signature carries one. */
  kid?: string;
  hasSigning: boolean;
  rekorVerified: boolean | null;
  rekorDetails: { logIndex?: number; logEntryUrl?: string } | null;
  /** The log's time in seconds, present only when it is a proved time (`rekorTime`). */
  rekorIntegratedTime?: number;
  /** Whether the log's time is a proved time, and why not (specification §8.3.3). It
   *  bounds a `deprecated` key (check #5) and rejects nothing by itself. */
  rekorTime: RekorTimeCheck;
  /** Cryptographic Merkle-inclusion verdict (#119): null when no proof was
   *  available, else the graded result (`inclusionVerified` / `checkpointVerified`),
   *  both false when the log entry does not record `packageHash`.
   *  Additive to `rekorVerified` (hash-parity). */
  rekorInclusion: RekorInclusionResult | null;
  /** Check #8's one status, over the carried proof and the log's answer, with the
   *  reason for `failed` and `unconfirmed`. `failed` rejects the node. */
  rekorCheck: RekorCheck;
  hasRekor: boolean;
  hasTimestamp: boolean;
  /** Cryptographic RFC 3161 TSA verdict (#119 P2a): null when no token was present,
   *  else the graded result (signature vs pinned TSA anchor, message-imprint match,
   *  genTime-in-validity). Additive to `hasTimestamp` (presence). */
  rfc3161: Rfc3161VerifyResult | null;
  keyTrust: KeyTrustResult | null;
  blobRefsVerified: boolean | null;
  blobRefs: BlobRefVerification[];
  contentCanonicalization: ContentCanonicalizationResolution | null;
  contentHash: ContentHashCheck | null;
  typeResolution: TypeResolution | null;
  signerIdentity: SignerIdentityCheck | null;
  /** Check #6 — the envelope `kid` against `metadata.signingKeyId`. Null when
   *  the package is absent, no signature envelope was supplied, or the
   *  signature was malformed: there is no envelope `kid` to read. */
  signingKeyIdConsistency: SigningKeyIdConsistencyCheck | null;
  captureMethodVocab: CaptureMethodVocabCheck | null;
  /** Check #16 — `metadata.contentProfile` (hub ADR-0029 §5). */
  contentProfile: ContentProfileCheck | null;
  /** Check #17 — whether a `datHere`-content-profile package carries
   *  `skillMetadata.skillText` (hub ADR-0038 §6). Null when the package is absent. */
  systemPrompt: SystemPromptCheck | null;
  lifecycle: LifecycleResolution;
}

/**
 * Check #10's reading of a signed chain and the sidecar's STATE (specification §8.10.4).
 * STATE gives the status when it states a withdrawal and no `withdraws`, `reinstates` or
 * `supersedes` names the record. One that names it and does not hold is present too: it
 * rejects the record, and STATE is not read. What `resolution` reports of the entries
 * that move no status is kept beside STATE's reading. A `resolution` that states a status
 * itself, which a caller can build with no entry in `chain`, is returned as it is.
 */
function lifecycleReading(
  resolution: LifecycleResolution | undefined,
  state: CommitmentLifecycleState | null | undefined,
): LifecycleResolution {
  const columns = resolveLifecycleFromLegacyColumns(state ?? {});
  if (!resolution) return columns;
  const { status, source, withdrawnAt, reinstatedAt, supersededAt } = resolution;
  const states = status !== 'active' || source === 'legacy-columns' || [withdrawnAt, reinstatedAt, supersededAt].some((t) => t !== undefined);
  const present = [...resolution.chain, ...(resolution.failedAttestations ?? [])];
  if (columns.source === 'none' || states || present.some((a) => LIFECYCLE_STATUS_ATTESTATION_TYPES.includes(a.type))) return resolution;
  return { ...resolution, ...columns, chain: resolution.chain };
}

/**
 * A fetcher that sends at most one request per URL and replays that request's
 * outcome to every later call for the same URL. `verifyRecord` makes one per
 * call and hands it to checks #9 and #4, which would otherwise each fetch a
 * raw-bytes/v1 BlobRef `output` (#90); the scope is one `verifyRecord` call.
 *
 * The outcome replays as it happened, so neither check reads anything
 * differently: a fetcher that threw throws again, a non-ok response is
 * non-ok again, and a body that could not be read fails again. The body is
 * read once, on first demand, and every caller receives the same
 * `ArrayBuffer`; the two checks only read it. The first call's `init` (its
 * abort signal) governs the one request. The underlying fetcher is resolved
 * when the request is sent (`globalThis.fetch` when none is injected), as the
 * checks resolve it.
 */
function oneFetchPerUrl(fetcher: FetchLike | undefined): FetchLike {
  type Response = Awaited<ReturnType<FetchLike>>;
  interface Held {
    response: Response;
    body?: Promise<ArrayBuffer>;
  }
  const requests = new Map<string, Promise<Held>>();
  return async (url, init) => {
    let request = requests.get(url);
    if (request === undefined) {
      const send = fetcher ?? (globalThis.fetch as unknown as FetchLike);
      request = Promise.resolve()
        .then(() => send(url, init))
        .then((response) => ({ response }));
      requests.set(url, request);
    }
    const held = await request;
    const body = (): Promise<ArrayBuffer> => {
      if (held.body === undefined) held.body = held.response.arrayBuffer();
      return held.body;
    };
    return {
      ok: held.response.ok,
      status: held.response.status,
      headers: held.response.headers,
      arrayBuffer: () => body(),
      text: async () => new TextDecoder().decode(await body()),
      json: async () => JSON.parse(new TextDecoder().decode(await body())) as unknown,
    };
  };
}

/**
 * Run the §9.2 check suite. The step order mirrors the server route exactly
 * (notably: Rekor and the timestamp before key-trust, because a deprecated-key trust
 * decision is bounded by the record's proved time).
 *
 * Named `verifyEvidence` before the 2026-08-19 vocabulary settlement; that
 * name remains exported as a deprecated alias of this exact function.
 */
export async function verifyRecord(
  input: VerifyInput,
  deps: VerifyDeps,
): Promise<VerifyResult> {
  const { package: pkg, packageHash } = input;

  // Step 1 — recompute the envelope hash (checks #1 + #13). Tri-state: a present
  // package recomputes to `verified` / `altered`; a null package is `unavailable`
  // (NOT `altered`) — its content was never fetched, so there is nothing to compare,
  // and `contentUnavailableReason` distinguishes a by-design redaction (private)
  // from a fetch failure (unfetchable). `hashMatch` stays a boolean for back-compat.
  let hashMatch = false;
  let recomputedHash: string | null = null;
  let envelopeIntegrity: EnvelopeIntegrityResult;
  if (pkg) {
    recomputedHash = recomputePackageHash(pkg);
    hashMatch = recomputedHash === packageHash;
    envelopeIntegrity = { status: hashMatch ? 'verified' : 'altered' };
  } else {
    envelopeIntegrity = {
      status: 'unavailable',
      reason: input.contentUnavailableReason ?? 'unfetchable',
    };
  }

  // Step 2 — signature (check #2), dispatching on the stored algorithm (#111).
  let signatureValid: boolean | null = null;
  let signatureFailReason: SignatureFailReason | undefined;
  let sigPublicKey: string | undefined;
  let sigKid: string | undefined;
  if (input.signatureMalformed) {
    // Present-but-corrupt signature column → invalid (no key handles). Gated on
    // `packageHash` to mirror the route's original parse-inside-hash-check block.
    if (packageHash) {
      signatureValid = false;
      signatureFailReason = 'signature_malformed';
    }
  } else if (input.signature && packageHash) {
    sigPublicKey = input.signature.publicKey;
    sigKid = envelopeKid(input.signature.kid);
    const verdict = evaluateSignature(
      packageHash,
      input.signature.signature,
      input.signature.publicKey,
      input.signature.algorithm,
    );
    signatureValid = verdict.valid;
    signatureFailReason = verdict.reason;
  }
  const hasSigning = !!input.signature || !!input.signatureMalformed;

  // Step 3 — Rekor (check #8). Hash-parity (online) and the entry's own time;
  // Merkle inclusion (#119) is verified cryptographically. The carried proof + body
  // verify inclusion OFFLINE (no fetch); otherwise the online fetch's entry carries
  // the proof. Carried-offline takes precedence — it is the zero-dependency property.
  // Either way the entry must record this record's hash (`rekor-binding.ts`).
  let rekorVerified: boolean | null = null;
  let rekorDetails: { logIndex?: number; logEntryUrl?: string } | null = null;
  let rekorInclusion: RekorInclusionResult | null = null;
  let rekorResult: RekorVerifyResult | null = null;
  if (input.rekorEntryId && packageHash) {
    rekorResult = await verifyRekorEntry(
      input.rekorEntryId,
      packageHash,
      { fetch: deps.fetch },
    );
    rekorVerified = rekorResult.verified;
    if (rekorResult.logIndex !== undefined) {
      rekorDetails = {
        logIndex: rekorResult.logIndex,
        logEntryUrl: rekorResult.logEntryUrl,
      };
    }
    if (rekorResult.inclusion) rekorInclusion = rekorResult.inclusion;
  }
  const carriedInclusion = readRekorInclusion(input.rekorEntryBody, input.rekorInclusionProof, packageHash);
  if (carriedInclusion) rekorInclusion = carriedInclusion;
  const rekorCheck = rekorCheckOf(
    !!(input.rekorEntryId || input.rekorInclusionProof || input.rekorEntryBody),
    carriedInclusion,
    rekorResult,
  );
  // The log's time is a proved time only for an entry check #8 confirms, and only when
  // the log's signature over it verifies (specification §8.3.3).
  const rekorTime = rekorTimeOf(rekorCheck.status === 'included' || rekorCheck.status === 'matched', [
    readRekorTime(input.rekorEntryBody, input, packageHash),
    ...(rekorResult?.time ? [rekorResult.time] : []),
  ]);

  // Step 3c — RFC 3161 timestamp (check #7, deep). Presence is `hasTimestamp`; when a
  // token + package hash are present, cryptographically verify the TSA signature over
  // the timestamped hash against the pinned TSA anchor (#119 P2a). Pure/offline.
  let rfc3161: Rfc3161VerifyResult | null = null;
  if (input.rfc3161Timestamp && packageHash) {
    rfc3161 = await verifyRfc3161Timestamp(input.rfc3161Timestamp, packageHash);
  }

  // Checks #9 and #4 share one fetch per BlobRef URL: under raw-bytes/v1 with a
  // BlobRef `output`, both read the same file (#90).
  const blobFetch = oneFetchPerUrl(deps.fetch);

  // Step 3b — blob references embedded in the package (check #9).
  let blobRefs: BlobRefVerification[] = [];
  let blobRefsVerified: boolean | null = null;
  if (pkg) {
    blobRefs = await verifyPackageBlobRefs(pkg, { fetch: blobFetch });
    if (blobRefs.length > 0) {
      blobRefsVerified = blobRefs.every((r) => r.ok);
    }
  }

  // Step 4 — key trust against the registry (check #5). A `deprecated` key is trusted
  // only for a package with a proved time earlier than `deprecatedAt`; of a verified
  // timestamp's time and the log's, the earlier counts.
  const signedBefore = provedTimeOf({ rekorTime, rfc3161 });
  // `evaluateKeyTrust` also applies the self-certifying signer's rule (hub ADR-0030
  // §3-§4, rule 3 as amended at G2; spec v0.1.9 §9.4).
  const keyTrust: KeyTrustResult | null = sigPublicKey
    ? evaluateKeyTrust({
        package: pkg,
        publicKey: sigPublicKey,
        ...(sigKid !== undefined ? { kid: sigKid } : {}),
        ...(signedBefore !== undefined ? { signedBefore } : {}),
        ...(deps.registry ? { registry: deps.registry } : {}),
        ...(deps.registryProvenance ? { registryProvenance: deps.registryProvenance } : {}),
      })
    : null;

  // Step 5 — canonicalization, content-hash, and envelope checks
  // (#3/#4/#6/#12/#14/#15/#16/#17). #4 fetches only for a raw-bytes/v1 BlobRef output.
  let contentCanonicalization: ContentCanonicalizationResolution | null = null;
  let contentHashCheck: ContentHashCheck | null = null;
  let typeResolution: TypeResolution | null = null;
  let signerIdentity: SignerIdentityCheck | null = null;
  let signingKeyIdConsistency: SigningKeyIdConsistencyCheck | null = null;
  let captureMethodVocab: CaptureMethodVocabCheck | null = null;
  let contentProfile: ContentProfileCheck | null = null;
  let systemPrompt: SystemPromptCheck | null = null;
  if (pkg) {
    contentCanonicalization = resolveContentCanonicalization(pkg);
    contentHashCheck = await verifyContentHashWithFetch(
      pkg,
      contentCanonicalization,
      input.legacyExternalHash ?? packageHash,
      { fetch: blobFetch },
    );
    typeResolution = resolvePackageType(pkg);
    signerIdentity = checkSignerIdentity(pkg, sigKid, deps.registry, sigPublicKey);
    if (input.signature && !input.signatureMalformed) {
      signingKeyIdConsistency = checkSigningKeyIdConsistency(pkg, input.signature.kid);
    }
    captureMethodVocab = checkCaptureMethodVocab(pkg);
    contentProfile = checkContentProfile(pkg);
    systemPrompt = checkSystemPrompt(pkg);
  }

  // Step 6 — lifecycle (check #10): the signed chain, or the sidecar's STATE.
  const lifecycle = lifecycleReading(deps.lifecycleResolution, input.lifecycle);

  return {
    hashMatch,
    envelopeIntegrity,
    recomputedHash,
    nodeId: recomputedHash,
    signatureValid,
    ...(signatureFailReason ? { signatureFailReason } : {}),
    ...(sigKid !== undefined ? { kid: sigKid } : {}),
    hasSigning,
    rekorVerified,
    rekorDetails,
    ...(rekorTime.integratedTime !== undefined ? { rekorIntegratedTime: rekorTime.integratedTime } : {}),
    rekorTime,
    rekorInclusion,
    rekorCheck,
    hasRekor: !!input.rekorEntryId,
    hasTimestamp: !!input.rfc3161Timestamp,
    rfc3161,
    keyTrust,
    blobRefsVerified,
    blobRefs,
    contentCanonicalization,
    contentHash: contentHashCheck,
    typeResolution,
    signerIdentity,
    signingKeyIdConsistency,
    captureMethodVocab,
    contentProfile,
    systemPrompt,
    lifecycle,
  };
}

/**
 * @deprecated Renamed to {@link verifyRecord} in the 2026-08-19 vocabulary
 * settlement — "evidence" is retired from the artifact/infrastructure brand
 * role and retained only for the epistemic Question/Evidence/Claim role (spec
 * §6.3, Appendix J; migration class `alias-and-deprecate`).
 *
 * This is the SAME function object, not a wrapper: `verifyEvidence ===
 * verifyRecord`. Existing callers keep working unchanged and get identical
 * results; the alias is removed no earlier than this package's next MAJOR
 * version. New code should import `verifyRecord`.
 */
export const verifyEvidence = verifyRecord;
