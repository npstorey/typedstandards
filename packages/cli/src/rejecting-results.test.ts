// The results that reject a record (specification §9.1.1), held to the command's tables:
// `verify` fails on each status §9.1.1 names and on no other. Every other status is
// reported. The rows below follow the specification's table, check by check.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SITE_TABLES, TIMESTAMP_REASON_TIERS } from './readings.ts';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { SEED_VARIABLE, fileInput, memoryIo, newSeed } from './harness.test.ts';

/** Per check: the command's tables for it, and the statuses in them that reject. */
const REJECTS: Record<string, Partial<Record<keyof typeof SITE_TABLES, readonly string[]>>> = {
  '#1': {
    ENVELOPE_INTEGRITY_ALTERED: ['altered'],
    ENVELOPE_INTEGRITY_VERIFIED: [],
    ENVELOPE_INTEGRITY_CONTENT_PRIVATE: [],
    ENVELOPE_INTEGRITY_UNAVAILABLE: [],
  },
  '#2': { SIGNATURE_SIGNALS: ['false', 'null'] },
  '#3': { CONTENT_CANONICALIZATION_SIGNALS: [] },
  '#4': { CONTENT_HASH_SIGNALS: ['content_hash_mismatch'] },
  '#5': { KEY_TRUST_SIGNALS: ['revoked', 'deprecated_invalid', 'unknown_status', 'unknown_key'] },
  '#6': { SIGNING_KEY_ID_SIGNALS: ['signingKeyId_mismatch'] },
  '#7': { TIMESTAMP_SIGNALS: ['failed'] },
  '#8': { REKOR_SIGNALS: ['failed'] },
  '#9': { BLOB_REF_REASON_SIGNALS: ['invalid_ref', 'size_mismatch', 'hash_mismatch'] },
  // A carried attestation that names the record: its hash or its signature fails.
  '#10': {
    LIFECYCLE_ATTESTATION_NODE_ID_SIGNALS: ['false'],
    LIFECYCLE_ATTESTATION_SIGNATURE_SIGNALS: ['false', 'null'],
    ATTESTATION_AUTHORIZATION_SIGNALS: ['signature_invalid', 'node_id_mismatch'],
    LIFECYCLE_ATTESTATION_MISSING_FIELD_SIGNALS: [],
    LIFECYCLE_ATTESTATION_OTHER_RECORD: [],
    LIFECYCLE_REINSTATEMENT_UNMATCHED: [],
  },
  '#12': { TYPE_RESOLUTION_SIGNALS: [] },
  '#14': { SIGNER_IDENTITY_SIGNALS: ['signer_identity_mismatch', 'key_derived_mismatch'] },
  '#15': { CAPTURE_METHOD_VOCAB_SIGNALS: ['captureMethod_unknown'] },
  '#16': { CONTENT_PROFILE_SIGNALS: [] },
  '#17': { SYSTEM_PROMPT_SIGNALS: [] },
};

test('verify fails on the statuses §9.1.1 names, and on no other', () => {
  const listed = new Set<string>();
  for (const [check, tables] of Object.entries(REJECTS)) {
    for (const [name, rejecting] of Object.entries(tables)) {
      listed.add(name);
      const tiers = SITE_TABLES[name as keyof typeof SITE_TABLES];
      // A table of one status is that status's tier alone.
      if (typeof tiers === 'string') {
        assert.equal(tiers === 'alarm', rejecting.length > 0, `${check} ${name}`);
        continue;
      }
      const alarms = Object.entries(tiers).filter(([, tier]) => tier === 'alarm').map(([status]) => status);
      assert.deepEqual(alarms.sort(), [...rejecting].sort(), `${check} ${name}`);
    }
  }
  assert.deepEqual([...listed].sort(), Object.keys(SITE_TABLES).sort(), 'every table is read');
});

test('check #7: a token rejects when it does not hold for the record, and not when this verifier cannot confirm it', () => {
  const reported = Object.entries(TIMESTAMP_REASON_TIERS).filter(([, tier]) => tier !== 'alarm');
  assert.ok(reported.length > 0 && reported.length < Object.keys(TIMESTAMP_REASON_TIERS).length);
  for (const [reason, tier] of reported) assert.equal(tier, 'attention', reason);
});

test('before check #1, and with no signature, the command refuses the file and calls nothing verified', async () => {
  const signing = memoryIo({ 'i.json': JSON.stringify(fileInput({ output: 'An answer.' })) }, { [SEED_VARIABLE]: newSeed().b64 });
  assert.equal(await run(['sign', '--input', 'i.json'], signing), EXIT.ok, signing.err.join(''));
  const text = signing.out.join('');
  const verify = async (file: string | Uint8Array) => {
    const io = memoryIo({ 'r.json': file });
    return { code: await run(['verify', '--input', 'r.json'], io), out: io.out.join('') };
  };
  assert.equal((await verify(text)).code, EXIT.ok, 'as signed');

  const signed = JSON.parse(text) as { package: Record<string, unknown>; envelopeHash: string; signature: unknown };
  const { signature: _s, ...unsigned } = signed;
  const refused: Array<[string, string | Uint8Array]> = [
    ['not UTF-8', Uint8Array.from([...new TextEncoder().encode(text.trimEnd().slice(0, -1)), 0xff, 0x7d])],
    ['not JSON', text.trimEnd().slice(0, -1)],
    ['a repeated member name', text.replace('{', '{"envelopeHash": "",')],
    ['an unpaired surrogate', JSON.stringify({ ...signed, package: { ...signed.package, output: '\ud800' } })],
    ['no signature', JSON.stringify(unsigned)],
  ];
  for (const [what, file] of refused) {
    const r = await verify(file);
    assert.ok(r.code === EXIT.usage || r.code === EXIT.verificationFailed, `${what}: exit ${r.code}`);
    assert.doesNotMatch(r.out, /"ok":\s*true/, what);
  }
});
