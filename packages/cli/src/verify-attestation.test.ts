// `verify --input` on one attestation, `{node, nodeId, signature}`, as `withdraw` and
// `attest` print it (typedstandards#120). Its integrity and signature are read, and
// what an attestation alone cannot settle is named: the target record always, and the
// signer's authorization unless verify-core's per-node check settles it.
//   - exit 0 when nothing reads alarm, 1 for an altered node or a bad signature, 2 for
//     input that is not one signed attestation;
//   - `notChecked` is in the JSON for a lone attestation only.
//
// Fixture provenance: no fixture file. Every node is signed in the test with a fresh
// random seed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildAttestationNode, deriveKeyDerivedIdentifierFromKey, signEnvelopeHash, type AttestationInput } from '@typedstandards/produce-core';
import { checkAttestationNode, type CarriedLifecycleNode } from '@typedstandards/verify-core';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { SEED_VARIABLE, cli, fileInput, memoryIo, newSeed, scratch } from './harness.test.ts';

const SIGNER = { bindingTier: 'pseudonymous', displayName: 'Example signer' };
const PLATFORM_SIGNER = { bindingTier: 'platform', displayName: 'Example platform', identifier: 'platform:example-publisher' };
const TARGET = 'a'.repeat(64);
const NODE = 'b'.repeat(64);
const NOT_CHECKED_TARGET = `the target record ${TARGET}`;
const NOT_CHECKED_AUTHORIZATION = "whether the signer was allowed to make this attestation";

const WITHDRAWS = ['attestation/withdraws/v1', { reason: 'a stated reason' }] as const;
const CORROBORATES = ['attestation/corroborates/v1', { scope: 'the reported totals' }] as const;
const PUBLISHER_ONLY = [
  WITHDRAWS,
  ['attestation/reinstates/v1', { priorWithdrawalNodeId: NODE }],
  ['attestation/supersedes/v1', { successorNodeId: NODE }],
  ['attestation/revises/v1', { successorNodeId: NODE }],
] as const;
const ANY_WITH_BINDING = [CORROBORATES, ['attestation/contradicts/v1', { scope: 'the reported totals' }]] as const;

type Node = CarriedLifecycleNode & { signature: { signature: string; publicKey: string; kid?: string } };

/** One attestation, signed by `seed`, in the shape `withdraw` and `attest` print. */
function signed([type, payload]: readonly [string, object], seed: Uint8Array = newSeed().bytes, signer: object = SIGNER): Node {
  const identifier = deriveKeyDerivedIdentifierFromKey(seed);
  const { node, nodeId } = buildAttestationNode({
    type,
    targetNodeId: TARGET,
    packageId: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4f',
    createdAt: '2026-09-26T12:00:00.000Z',
    signingKeyId: identifier,
    signer: { identifier, ...signer },
    ...payload,
  } as unknown as AttestationInput);
  return JSON.parse(JSON.stringify({ node, nodeId, signature: signEnvelopeHash(nodeId, seed, identifier) })) as Node;
}

async function verify(input: unknown, args: string[] = [], files: Record<string, string> = {}) {
  const io = memoryIo({ 'n.json': JSON.stringify(input), ...files });
  const code = await run(['verify', '--input', 'n.json', ...args], io);
  return { code, out: io.out.join(''), err: io.err.join('') };
}

const lines = (notChecked: string[]) => notChecked.map((what) => `typedstandards verify: not checked offline: ${what}\n`).join('');

for (const c of [...PUBLISHER_ONLY, ...ANY_WITH_BINDING]) {
  test(`what withdraw or attest prints for ${c[0]} verifies alone: exit 0, and what was not checked is stated in the JSON and on stderr`, async () => {
    const io = memoryIo({ 'i.json': JSON.stringify({ type: c[0], targetNodeId: TARGET, signer: SIGNER, ...c[1] }) }, { [SEED_VARIABLE]: newSeed().b64 });
    assert.equal(await run([c === WITHDRAWS ? 'withdraw' : 'attest', '--input', 'i.json'], io), EXIT.ok, io.err.join(''));
    const printed = JSON.parse(io.out.join('')) as Node;
    const r = await verify(printed);
    // Any signer with a bound key may corroborate or contradict, and a did:key binds
    // by derivation, so that rule is settled without the target.
    const settled = (ANY_WITH_BINDING as readonly unknown[]).includes(c);
    const notChecked = settled ? [NOT_CHECKED_TARGET] : [NOT_CHECKED_TARGET, NOT_CHECKED_AUTHORIZATION];
    assert.equal(r.code, EXIT.ok, r.err);
    assert.deepEqual(JSON.parse(r.out), { ok: true, nodeId: printed.nodeId, failures: [], notChecked });
    assert.equal(r.err, lines(notChecked));
  });
}

test('--json adds checks, which is verify-core\'s checkAttestationNode reading, and no lifecycle', async () => {
  const n = signed(WITHDRAWS);
  const r = await verify(n, ['--json']);
  const doc = JSON.parse(r.out) as Record<string, unknown>;
  assert.deepEqual(Object.keys(doc), ['ok', 'nodeId', 'failures', 'notChecked', 'checks']);
  assert.deepEqual(doc['checks'], JSON.parse(JSON.stringify(checkAttestationNode(n))));
});

test('an altered node, a changed nodeId, another node\'s signature and another key each exit 1 and name the failure', async () => {
  const n = signed(WITHDRAWS);
  const other = signed(CORROBORATES);
  const nodeId = { check: '#10', field: 'attestation.nodeId', status: 'false' };
  const signature = { check: '#10', field: 'attestation.signature', status: 'signature_mismatch' };
  const cases: Array<[string, unknown, object[]]> = [
    ['an altered field', { ...n, node: { ...n.node, reason: 'another reason' } }, [nodeId, signature]],
    ['an altered target', { ...n, node: { ...n.node, targetNodeId: NODE } }, [nodeId, signature]],
    ['a changed nodeId', { ...n, nodeId: NODE }, [nodeId]],
    ['another node\'s signature', { ...n, signature: { ...n.signature, signature: other.signature.signature } }, [signature]],
    ['another key', { ...n, signature: { ...n.signature, publicKey: other.signature.publicKey } }, [signature]],
    ['a signature that is not base64', { ...n, signature: { ...n.signature, signature: '%%%' } }, [{ ...signature, status: 'signature_malformed' }]],
    ['an empty signature', { ...n, signature: { ...n.signature, signature: '' } }, [{ ...signature, status: 'signature_malformed' }]],
    ['an empty publicKey', { ...n, signature: { ...n.signature, publicKey: '' } }, [{ ...signature, status: 'public_key_malformed' }]],
  ];
  for (const [label, input, failures] of cases) {
    const r = await verify(input);
    assert.equal(r.code, EXIT.verificationFailed, `${label}: ${r.err}`);
    const doc = JSON.parse(r.out) as { ok: boolean; failures: object[]; notChecked: string[] };
    assert.equal(doc.ok, false, label);
    assert.deepEqual(doc.failures, failures, label);
    assert.ok(doc.notChecked.includes(NOT_CHECKED_AUTHORIZATION), label);
    assert.match(r.err, /#10 attestation\.(nodeId: false|signature: (signature_mismatch|signature_malformed|public_key_malformed)) \(alarm\)/, label);
  }
});

test('a did:key signer the key does not derive reads key_unbound (attention), exit 0, for every type', async () => {
  const identifier = deriveKeyDerivedIdentifierFromKey(newSeed().bytes);
  for (const c of [...PUBLISHER_ONLY, ...ANY_WITH_BINDING]) {
    const r = await verify(signed(c, newSeed().bytes, { ...SIGNER, identifier }));
    assert.equal(r.code, EXIT.ok, `${c[0]}: ${r.err}`);
    assert.match(r.err, /^typedstandards verify: #10 attestation\.signer: key_unbound \(attention\)$/m, c[0]);
  }
});

test('a signer identifier that is not a did:key: the authorization is stated as not checked for every type', async () => {
  for (const c of [...PUBLISHER_ONLY, ...ANY_WITH_BINDING]) {
    const r = await verify(signed(c, newSeed().bytes, PLATFORM_SIGNER));
    assert.equal(r.code, EXIT.ok, `${c[0]}: ${r.err}`);
    assert.deepEqual((JSON.parse(r.out) as { notChecked: string[] }).notChecked, [NOT_CHECKED_TARGET, NOT_CHECKED_AUTHORIZATION], c[0]);
  }
});

test('a required §8.12.1 field the node lacks reads attention by name', async () => {
  const r = await verify(signed(['attestation/reinstates/v1', {}]));
  assert.equal(r.code, EXIT.ok, r.err);
  assert.match(r.err, /#10 attestation\.priorWithdrawalNodeId: missing_required_field \(attention\)/);
});

test('input that is not one signed attestation exits 2 with nothing on stdout', async () => {
  const n = signed(WITHDRAWS);
  const { nodeId: _n, ...noNodeId } = n;
  const { node: _o, ...noNode } = n;
  const { signature: _s, ...noSignature } = n;
  const cases: Array<[unknown, RegExp, string[]?]> = [
    [noNodeId, /is missing nodeId/],
    [noNode, /is missing node/],
    [noSignature, /is missing signature/],
    [{ ...n, extra: 1 }, /extra: not part of --input/],
    [{ ...n, node: [] }, /node must be an object/],
    [{ ...n, nodeId: 1 }, /nodeId must be a string/],
    [{ ...n, signature: null }, /signature must be an object with a signature and a publicKey string/],
    [{ ...n, node: { ...n.node, type: 'content/analysis/v1' } }, /node\.type must be an attestation type/],
    [{ ...n, node: { ...n.node, type: undefined } }, /node\.type must be an attestation type/],
    [[n], /--input must be a JSON object/],
    [n, /--package: the input is one attestation/, ['--package', 'p.json']],
    [n, /--blob: the input is one attestation/, ['--blob', 'p.json']],
  ];
  for (const [input, message, args] of cases) {
    const r = await verify(input, args, { 'p.json': '{}' });
    assert.equal(r.code, EXIT.usage, `${String(message)}: ${r.err}`);
    assert.equal(r.out, '');
    assert.match(r.err, message);
  }
});

test('the built bin: verify of a record and of a view print no notChecked, and of the withdrawal alone does', () => {
  const dir = scratch();
  try {
    const env = { [SEED_VARIABLE]: newSeed().b64 };
    const s = cli(['sign', '--input', dir.write('in.json', JSON.stringify(fileInput())), '--output-file', dir.write('f.txt', 'A signed file.\n')], { env });
    const w = cli(['withdraw', '--input', '-'], { env, stdin: JSON.stringify({ targetNodeId: s.json()['envelopeHash'], reason: 'a stated reason', signer: SIGNER }) });
    const view = cli(['view', '--signed', dir.write('s.json', s.out), '--visibility', 'public', '--withdrawal', dir.write('w.json', w.out)]);
    for (const [doc, keys] of [
      [s.out, ['ok', 'nodeId', 'failures']],
      [view.out, ['ok', 'nodeId', 'failures']],
      [w.out, ['ok', 'nodeId', 'failures', 'notChecked']],
    ] as const) {
      const v = cli(['verify', '--input', '-'], { stdin: doc });
      assert.equal(v.code, 0, v.err);
      assert.deepEqual(Object.keys(v.json()), keys);
    }
  } finally {
    dir.cleanup();
  }
});
