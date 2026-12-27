// Host-builder tests (spec §8.15, hub ADR-0040): the golden bytes of the
// §8.15.1 example payload and of the reference application's documented example
// payload, the node's key order, the one required field, and a refusal for each
// rule of the §8.15.1 table.
//
// Fixtures (provenance: `__fixtures__/README.md`): `host-s8151-payload.json` is
// the specification's example payload, copied from the hub;
// `host-website-payload.json` is the reference application's documented example,
// copied from its publishing document; `host-golden-inputs.json` holds the fixed
// determinism inputs; `host-golden.node.json` and `host-website-golden.node.json`
// are the nodes, serialized as `JSON.stringify(node, null, 2) + '\n'`.
//
// The builder is reached through a variable specifier, so this file links and
// type-checks before `host.ts` exists, and each test fails on its own then.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as verifyCore from '@typedstandards/verify-core';
import {
  computeContentHashSha256,
  computeEnvelopeHash,
  LEGACY_JSON_CANONICALIZATION,
  resolvePackageType,
} from '@typedstandards/verify-core';

type Json = Record<string, unknown>;
interface HostModule {
  buildHostNode(input: Json): { node: Json & { metadata: Json }; nodeId: string };
  CONTENT_HOST: string;
  HostNodeError: new (field: string, rule: string) => Error & { field: string };
}

const HOST_MODULE = './host.ts';
const load = async (): Promise<HostModule> => (await import(HOST_MODULE)) as HostModule;

const fixtureText = (name: string): string =>
  readFileSync(new URL(`./__fixtures__/${name}`, import.meta.url), 'utf8');
const serialize = (node: unknown): string => JSON.stringify(node, null, 2) + '\n';
const sha256 = (text: string): string => crypto.createHash('sha256').update(text).digest('hex');

const S8151_TEXT = fixtureText('host-s8151-payload.json');
const S8151 = JSON.parse(S8151_TEXT) as Json;
const WEBSITE_TEXT = fixtureText('host-website-payload.json');
const WEBSITE = JSON.parse(WEBSITE_TEXT) as Json;
const INPUTS = JSON.parse(fixtureText('host-golden-inputs.json')) as { s8151: Json; website: Json };
const GOLDEN_TEXT = fixtureText('host-golden.node.json');
const WEBSITE_GOLDEN_TEXT = fixtureText('host-website-golden.node.json');

/** The golden input: the fixed determinism inputs plus the §8.15.1 payload. */
function goldenInput(): Json {
  return { ...structuredClone(INPUTS.s8151), ...structuredClone(S8151) };
}

/** The website example's payload: its fields other than the structural `type`. */
function websitePayload(): Json {
  const { type: _type, ...payload } = structuredClone(WEBSITE);
  return payload;
}

/** The golden input with one change applied to a fresh copy. */
function inputWith(change: (input: Json) => void): Json {
  const input = goldenInput();
  change(input);
  return input;
}

/** The smallest valid input: the determinism inputs and hostIdentifier alone. */
function minimalInput(): Json {
  return { ...structuredClone(INPUTS.s8151), hostIdentifier: 'https://records.example.org' };
}

async function refusedWith(input: Json, field: string, message: string): Promise<void> {
  const { buildHostNode, HostNodeError } = await load();
  assert.throws(
    () => buildHostNode(input),
    (err: unknown) => {
      assert.ok(err instanceof HostNodeError, `a HostNodeError: ${String(err)}`);
      assert.equal(err.name, 'HostNodeError');
      assert.equal(err.field, field);
      assert.equal(err.message, message);
      return true;
    },
    message,
  );
}

// --- The payload fixtures are the two documented examples ----------------------

test('payload fixture: the bytes of spec §8.15.1 (hub 86411800, lines 1564-1574)', () => {
  assert.equal(sha256(S8151_TEXT), '7c12b37768de87cd5cedddb3f57c7b27c6e4724b0d8b03f722600d6e872eb70c');
  assert.deepEqual(S8151, {
    hostIdentifier: 'https://records.example.org',
    displayName: 'Example Records',
    listIn: ['https://typedstandards.org'],
    recordsList: 'https://records.example.org/records.json',
    claimTypesServed: ['content/analysis/v1'],
    filterPolicy: 'https://records.example.org/policy/filter',
    governance: 'https://records.example.org/policy/governance',
    retention: 'indefinite',
    requiresAdversarialEvalOnPublication: false,
  });
});

test('payload fixture: the bytes of the reference application\'s documented example (records-publish.md:676-688 at 1237fc8)', () => {
  assert.equal(sha256(WEBSITE_TEXT), 'b45426cb6717fd239d5752c7cbd22942b181523ed0d950d2964cfb03a4353d28');
  assert.deepEqual(WEBSITE, {
    type: 'content/host/v1',
    hostIdentifier: 'https://civicaitools.org',
    claimTypesServed: ['content/analysis/v1'],
    filterPolicy: '<URL>',
    governance: '<URL>',
    retention: 'indefinite',
    requiresAdversarialEvalOnPublication: {
      required: true,
      minOverallScore: null,
      minEvaluatorBindingTier: 'oauth',
    },
  });
});

// --- Golden bytes ------------------------------------------------------------

test('golden: the §8.15.1 payload under the fixed inputs builds the committed bytes', async () => {
  const { buildHostNode } = await load();
  const { node, nodeId } = buildHostNode(goldenInput());
  assert.equal(serialize(node), GOLDEN_TEXT);
  assert.equal(nodeId, computeEnvelopeHash(JSON.parse(GOLDEN_TEXT) as Json));
  assert.equal(nodeId, '8c54f98f402ff3d78038ec06891e52dc0b9b86a96a7c1eaa7ed0dfe700440062');
});

// ADR-0040 Consequences: "The reference application's documented field contract
// stays valid as written". The builder takes every field of its example payload
// as given, none renamed or retyped, and the node it builds carries the example's
// `type`.
test('golden: the reference application\'s documented example builds the committed bytes, no field renamed or retyped', async () => {
  const { buildHostNode } = await load();
  const { node, nodeId } = buildHostNode({ ...structuredClone(INPUTS.website), ...websitePayload() });
  assert.equal(serialize(node), WEBSITE_GOLDEN_TEXT);
  assert.equal(nodeId, computeEnvelopeHash(JSON.parse(WEBSITE_GOLDEN_TEXT) as Json));
  assert.equal(nodeId, '8e8e7da6db257d53f18301606ce68fbde4dc750e4c8fcd42ab8ab5c3594d2654');
  assert.equal(node['type'], WEBSITE['type']);
  const payload = websitePayload();
  assert.deepEqual(Object.fromEntries(Object.keys(payload).map((k) => [k, node[k]])), payload);
});

test('golden: the payload inside the committed node deep-equals the §8.15.1 block', () => {
  const golden = JSON.parse(GOLDEN_TEXT) as Json;
  assert.deepEqual(Object.fromEntries(Object.keys(S8151).map((k) => [k, golden[k]])), S8151);
});

test('golden: contentHash is legacy-json/v1 over the node minus contentHash, in both goldens', () => {
  for (const text of [GOLDEN_TEXT, WEBSITE_GOLDEN_TEXT]) {
    const { contentHash, ...rest } = JSON.parse(text) as Json;
    assert.deepEqual(contentHash, { sha256: computeContentHashSha256(rest, LEGACY_JSON_CANONICALIZATION) });
  }
});

test('deterministic: identical inputs, identical bytes and nodeId', async () => {
  const { buildHostNode } = await load();
  const a = buildHostNode(goldenInput());
  const b = buildHostNode(goldenInput());
  assert.equal(serialize(a.node), serialize(b.node));
  assert.equal(a.nodeId, b.nodeId);
});

// --- Shape -------------------------------------------------------------------

test('key order: metadata, type, signer, contentCanonicalization, the payload in §8.15.1 table order, contentHash', async () => {
  const { buildHostNode } = await load();
  const { node } = buildHostNode(goldenInput());
  assert.deepEqual(Object.keys(node), [
    'metadata',
    'type',
    'signer',
    'contentCanonicalization',
    'hostIdentifier',
    'claimTypesServed',
    'filterPolicy',
    'governance',
    'retention',
    'requiresAdversarialEvalOnPublication',
    'listIn',
    'displayName',
    'recordsList',
    'contentHash',
  ]);
  assert.deepEqual(Object.keys(node.metadata), ['schemaVersion', 'packageId', 'createdAt', 'signingKeyId']);
});

test('shape: type content/host/v1, schemaVersion 0.1.0, legacy-json/v1, no targetNodeId, no output, check #12 ok', async () => {
  const { buildHostNode } = await load();
  const { node } = buildHostNode(goldenInput());
  assert.equal(node['type'], 'content/host/v1');
  assert.equal(node.metadata['schemaVersion'], '0.1.0');
  assert.equal(node['contentCanonicalization'], LEGACY_JSON_CANONICALIZATION);
  assert.ok(!('targetNodeId' in node));
  assert.ok(!('output' in node));
  assert.deepEqual(resolvePackageType(node), { status: 'ok', type: 'content/host/v1' });
});

test('CONTENT_HOST is verify-core\'s constant, re-exported', async () => {
  const { CONTENT_HOST } = await load();
  assert.equal(CONTENT_HOST, 'content/host/v1');
  assert.equal(CONTENT_HOST, (verifyCore as Json)['CONTENT_HOST']);
});

// ADR-0040 §A (G0-8 = A): a valid record needs hostIdentifier only.
test('hostIdentifier alone is a valid declaration: no optional field is emitted', async () => {
  const { buildHostNode } = await load();
  const { node, nodeId } = buildHostNode(minimalInput());
  assert.deepEqual(Object.keys(node), [
    'metadata',
    'type',
    'signer',
    'contentCanonicalization',
    'hostIdentifier',
    'contentHash',
  ]);
  assert.equal(nodeId, computeEnvelopeHash(node));
});

test('an optional field given as undefined is absent, as JSON carries it', async () => {
  const { buildHostNode } = await load();
  const { node } = buildHostNode({ ...minimalInput(), displayName: undefined, listIn: undefined });
  assert.ok(!('displayName' in node));
  assert.ok(!('listIn' in node));
  assert.equal(serialize(node), serialize(buildHostNode(minimalInput()).node));
});

test('the payload is emitted in table order whatever order the input gives it', async () => {
  const { buildHostNode } = await load();
  const reversed = Object.fromEntries(Object.entries(goldenInput()).reverse());
  assert.equal(serialize(buildHostNode(reversed).node), GOLDEN_TEXT);
  const evalReordered = {
    ...structuredClone(INPUTS.website),
    ...websitePayload(),
    requiresAdversarialEvalOnPublication: { minEvaluatorBindingTier: 'oauth', minOverallScore: null, required: true },
  };
  assert.equal(serialize(buildHostNode(evalReordered).node), WEBSITE_GOLDEN_TEXT);
});

test('the node holds copies: changing the input after the build leaves the node unchanged', async () => {
  const { buildHostNode } = await load();
  const input: Json = { ...structuredClone(INPUTS.website), ...websitePayload(), listIn: ['https://typedstandards.org'] };
  const { node } = buildHostNode(input);
  const before = serialize(node);
  (input['claimTypesServed'] as string[]).push('extra');
  (input['listIn'] as string[]).push('https://other.example');
  (input['requiresAdversarialEvalOnPublication'] as Json)['required'] = false;
  assert.equal(serialize(node), before);
});

test('accepted hostIdentifier forms: a port that is not 443, an internationalized name in its ASCII form', async () => {
  const { buildHostNode } = await load();
  for (const origin of ['https://records.example.org:8443', 'https://xn--bcher-kva.example', 'https://a.b.example.org']) {
    assert.equal(buildHostNode({ ...minimalInput(), hostIdentifier: origin }).node['hostIdentifier'], origin);
  }
});

test('requiresAdversarialEvalOnPublication: true, false, and the object with a score floor, all pass', async () => {
  const { buildHostNode } = await load();
  for (const value of [
    true,
    false,
    { required: true, minOverallScore: 0.5, minEvaluatorBindingTier: null },
    { required: false, minOverallScore: null, minEvaluatorBindingTier: 'organization' },
  ]) {
    const { node } = buildHostNode({ ...minimalInput(), requiresAdversarialEvalOnPublication: value });
    assert.deepEqual(node['requiresAdversarialEvalOnPublication'], value);
  }
});

test('a score floor of 0 is carried as 0: null is the value that means no floor', async () => {
  const { buildHostNode } = await load();
  const build = (minOverallScore: number | null) =>
    buildHostNode({ ...goldenInput(), requiresAdversarialEvalOnPublication: { required: true, minOverallScore, minEvaluatorBindingTier: null } });
  const zero = build(0);
  assert.deepEqual(zero.node['requiresAdversarialEvalOnPublication'], { required: true, minOverallScore: 0, minEvaluatorBindingTier: null });
  assert.notEqual(zero.nodeId, build(null).nodeId);
});

test('address fields and retention are strings whose form is not checked; claimTypesServed may be empty', async () => {
  const { buildHostNode } = await load();
  const { node } = buildHostNode({
    ...minimalInput(),
    filterPolicy: 'http://not-https.example/policy',
    governance: '',
    recordsList: 'records.json',
    retention: 'P30D',
    claimTypesServed: [],
  });
  assert.equal(node['filterPolicy'], 'http://not-https.example/policy');
  assert.equal(node['governance'], '');
  assert.equal(node['recordsList'], 'records.json');
  assert.equal(node['retention'], 'P30D');
  assert.deepEqual(node['claimTypesServed'], []);
});

// --- Refusals: hostIdentifier --------------------------------------------------

test('refuses a missing hostIdentifier, deleted or given as undefined', async () => {
  await refusedWith(inputWith((i) => delete i['hostIdentifier']), 'hostIdentifier', 'buildHostNode: hostIdentifier is required');
  await refusedWith(inputWith((i) => (i['hostIdentifier'] = undefined)), 'hostIdentifier', 'buildHostNode: hostIdentifier is required');
});

test('refuses a hostIdentifier that is not a string', async () => {
  for (const bad of [1, null, true, ['https://records.example.org'], {}]) {
    await refusedWith(
      inputWith((i) => (i['hostIdentifier'] = bad)),
      'hostIdentifier',
      'buildHostNode: hostIdentifier must be a string',
    );
  }
});

const NOT_HTTPS: ReadonlyArray<readonly [string, string]> = [
  ['http://records.example.org', 'must start with https://'],
  ['records.example.org', 'must start with https://'],
  ['HTTPS://records.example.org', 'must start with https://'],
  ['', 'must start with https://'],
  [' https://records.example.org', 'must start with https://'],
  ['https://', 'is not a URL'],
  ['https://exa mple.org', 'is not a URL'],
];

const NOT_ORIGIN_FORM: ReadonlyArray<readonly [string, string]> = [
  ['https://Records.Example.org', 'https://records.example.org'],
  ['https://records.example.org/', 'https://records.example.org'],
  ['https://records.example.org/records', 'https://records.example.org'],
  ['https://records.example.org?x=1', 'https://records.example.org'],
  ['https://records.example.org#top', 'https://records.example.org'],
  ['https://records.example.org:443', 'https://records.example.org'],
  ['https://records.example.org:08443', 'https://records.example.org:8443'],
  ['https://host@records.example.org', 'https://records.example.org'],
  ['https://bücher.example', 'https://xn--bcher-kva.example'],
  ['https://records.example.org ', 'https://records.example.org'],
];

const ORIGIN_FORM =
  'is not in origin form (lower case, ASCII, no default port, no path, query, fragment, user information or trailing /); its origin is';

test('refuses a hostIdentifier that is not an https origin', async () => {
  for (const [bad, reason] of NOT_HTTPS) {
    await refusedWith(
      inputWith((i) => (i['hostIdentifier'] = bad)),
      'hostIdentifier',
      `buildHostNode: hostIdentifier must be an https origin in the §8.15.1 form, and ${JSON.stringify(bad)} ${reason}`,
    );
  }
});

test('refuses a hostIdentifier that is an https URL but not in the §8.15.1 origin form, naming its origin', async () => {
  for (const [bad, origin] of NOT_ORIGIN_FORM) {
    await refusedWith(
      inputWith((i) => (i['hostIdentifier'] = bad)),
      'hostIdentifier',
      `buildHostNode: hostIdentifier must be an https origin in the §8.15.1 form, and ${JSON.stringify(bad)} ${ORIGIN_FORM} ${origin}`,
    );
  }
});

// --- Refusals: the optional fields --------------------------------------------

test('refuses claimTypesServed that is not an array of strings', async () => {
  for (const bad of ['content/analysis/v1', null, {}, 1]) {
    await refusedWith(
      inputWith((i) => (i['claimTypesServed'] = bad)),
      'claimTypesServed',
      'buildHostNode: claimTypesServed must be an array of strings',
    );
  }
  await refusedWith(
    inputWith((i) => (i['claimTypesServed'] = ['content/analysis/v1', 2])),
    'claimTypesServed[1]',
    'buildHostNode: claimTypesServed[1] must be a string',
  );
  const sparse: string[] = ['content/analysis/v1'];
  sparse[2] = 'content/layout/v1';
  await refusedWith(
    inputWith((i) => (i['claimTypesServed'] = sparse)),
    'claimTypesServed[1]',
    'buildHostNode: claimTypesServed[1] must be a string',
  );
});

test('refuses filterPolicy, governance, retention and recordsList that are not strings', async () => {
  for (const field of ['filterPolicy', 'governance', 'retention', 'recordsList']) {
    for (const bad of [1, null, true, ['x'], {}]) {
      await refusedWith(inputWith((i) => (i[field] = bad)), field, `buildHostNode: ${field} must be a string`);
    }
  }
});

test('refuses displayName that is not a string, or is empty', async () => {
  for (const bad of [1, null, false, ['Example Records'], {}]) {
    await refusedWith(inputWith((i) => (i['displayName'] = bad)), 'displayName', 'buildHostNode: displayName must be a string');
  }
  await refusedWith(inputWith((i) => (i['displayName'] = '')), 'displayName', 'buildHostNode: displayName must not be empty');
});

test('refuses listIn that is not an array, or is empty', async () => {
  for (const bad of ['https://typedstandards.org', null, {}, true]) {
    await refusedWith(inputWith((i) => (i['listIn'] = bad)), 'listIn', 'buildHostNode: listIn must be an array of strings');
  }
  await refusedWith(inputWith((i) => (i['listIn'] = [])), 'listIn', 'buildHostNode: listIn must not be empty');
});

test('refuses a listIn entry that is not a string, or not an https origin in the §8.15.1 form', async () => {
  await refusedWith(
    inputWith((i) => (i['listIn'] = ['https://typedstandards.org', 7])),
    'listIn[1]',
    'buildHostNode: listIn[1] must be a string',
  );
  await refusedWith(
    inputWith((i) => (i['listIn'] = ['http://typedstandards.org'])),
    'listIn[0]',
    'buildHostNode: listIn[0] must be an https origin in the §8.15.1 form, and "http://typedstandards.org" must start with https://',
  );
  await refusedWith(
    inputWith((i) => (i['listIn'] = ['https://typedstandards.org', 'https://typedstandards.org/'])),
    'listIn[1]',
    `buildHostNode: listIn[1] must be an https origin in the §8.15.1 form, and "https://typedstandards.org/" ${ORIGIN_FORM} https://typedstandards.org`,
  );
});

test('refuses requiresAdversarialEvalOnPublication that is neither a boolean nor an object', async () => {
  for (const bad of ['true', 1, null, [], [true]]) {
    await refusedWith(
      inputWith((i) => (i['requiresAdversarialEvalOnPublication'] = bad)),
      'requiresAdversarialEvalOnPublication',
      'buildHostNode: requiresAdversarialEvalOnPublication must be a boolean or an object',
    );
  }
});

test('refuses a requiresAdversarialEvalOnPublication object with a member missing, of the wrong type, or outside the table', async () => {
  const field = 'requiresAdversarialEvalOnPublication';
  const full = { required: true, minOverallScore: null, minEvaluatorBindingTier: 'oauth' };
  for (const member of ['required', 'minOverallScore', 'minEvaluatorBindingTier']) {
    const value: Json = { ...full };
    delete value[member];
    await refusedWith(inputWith((i) => (i[field] = value)), `${field}.${member}`, `buildHostNode: ${field}.${member} is required`);
  }
  for (const bad of ['true', 1, null]) {
    await refusedWith(
      inputWith((i) => (i[field] = { ...full, required: bad })),
      `${field}.required`,
      `buildHostNode: ${field}.required must be a boolean`,
    );
  }
  for (const bad of ['0.5', true, Number.NaN, Number.POSITIVE_INFINITY, {}]) {
    await refusedWith(
      inputWith((i) => (i[field] = { ...full, minOverallScore: bad })),
      `${field}.minOverallScore`,
      `buildHostNode: ${field}.minOverallScore must be a finite number or null`,
    );
  }
  for (const bad of [1, false, ['oauth']]) {
    await refusedWith(
      inputWith((i) => (i[field] = { ...full, minEvaluatorBindingTier: bad })),
      `${field}.minEvaluatorBindingTier`,
      `buildHostNode: ${field}.minEvaluatorBindingTier must be a string or null`,
    );
  }
  await refusedWith(
    inputWith((i) => (i[field] = { ...full, maxAgeDays: 30 })),
    `${field}.maxAgeDays`,
    `buildHostNode: ${field} has a member outside §8.15.1: "maxAgeDays"`,
  );
});

// targetNodeId and output are the structural members a host node never carries
// (§8.15.2); type is set by the builder; subjectCategoryFilter and mirrors are
// proposed issue 008's optional fields that ADR-0040 §H does not ratify.
test('refuses an input member outside the table: targetNodeId, output, type and the unratified fields among them', async () => {
  for (const extra of ['targetNodeId', 'output', 'type', 'subjectCategoryFilter', 'mirrors', 'hostPolicy']) {
    await refusedWith(
      inputWith((i) => (i[extra] = 'x')),
      extra,
      `buildHostNode: input has a member outside §8.15.1: "${extra}"`,
    );
  }
});
