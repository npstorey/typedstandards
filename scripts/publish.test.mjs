// The publish script's pure helpers (typedstandards#113 D12, #112).
// Run: node --test scripts/publish.test.mjs
// A CI step (#129). It must not reach the npm registry: every fetch is a stub, and
// the one npm command it spawns, a local `npm pack`, runs --no-update-notifier:
// npm otherwise asks the registry for its own latest version when CI is unset
// (measured: one GET /npm; --offline does not stop it).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync, gzipSync } from 'node:zlib';
import {
  PACKAGES,
  changelogHeadingProblem,
  expectedHeading,
  fetchPublishedTarball,
  fetchRegistryDocument,
  filesOutside,
  headingCheckPackages,
  inRepoRanges,
  installedContentProblems,
  isFullSha,
  localDate,
  normalizeBin,
  oneLine,
  publishArgs,
  rangeAdmits,
  rangeProblems,
  readBackProblems,
  registryHeaders,
  registryUrl,
  sha512Integrity,
  tarFiles,
  waitDelays,
} from './publish-lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const manifestOf = (dir) => JSON.parse(readFileSync(join(ROOT, dir, 'package.json'), 'utf8'));

/** A fetch stub that records each request and answers with `status` and `body`. */
function recordingFetch(status, body = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return { status, ok: status >= 200 && status < 300, json: async () => body };
  };
  return { calls, fetchImpl };
}

// ---- the registry read (#112) ----

test('the registry URL carries a cache-busting query of the current time', () => {
  assert.equal(
    registryUrl('@typedstandards/verify-core', 179000000123),
    'https://registry.npmjs.org/@typedstandards%2fverify-core?t=179000000123',
  );
  assert.notEqual(registryUrl('@typedstandards/cli', 1), registryUrl('@typedstandards/cli', 2));
  assert.throws(() => registryUrl('@typedstandards/cli', undefined), TypeError);
});

test('the registry request headers ask for no-cache', () => {
  const h = registryHeaders();
  assert.equal(h['cache-control'], 'no-cache');
  assert.equal(h.accept, 'application/json');
});

test('every registry read sends the no-cache header and a fresh ?t= query', async () => {
  const { calls, fetchImpl } = recordingFetch(200, { versions: {} });
  let t = 179000000000;
  const now = () => (t += 1000);
  await fetchRegistryDocument('@typedstandards/produce-core', { fetchImpl, now });
  await fetchRegistryDocument('@typedstandards/produce-core', { fetchImpl, now });
  assert.equal(calls.length, 2);
  for (const { url, init } of calls) {
    const u = new URL(url);
    assert.equal(u.origin + u.pathname, 'https://registry.npmjs.org/@typedstandards%2fproduce-core');
    assert.match(u.searchParams.get('t') ?? '', /^\d+$/, `no cache-busting query on ${url}`);
    assert.equal(new Headers(init.headers).get('cache-control'), 'no-cache', `no no-cache header on ${url}`);
  }
  assert.notEqual(calls[0].url, calls[1].url, 'two reads share one URL, so a cache could answer the second');
});

test('a 404 reads as null; another failure throws', async () => {
  assert.equal(await fetchRegistryDocument('@typedstandards/cli', { fetchImpl: recordingFetch(404).fetchImpl }), null);
  await assert.rejects(fetchRegistryDocument('@typedstandards/cli', { fetchImpl: recordingFetch(503).fetchImpl }), /503/);
  const doc = { versions: { '0.2.0': {} } };
  assert.deepEqual(await fetchRegistryDocument('@typedstandards/cli', { fetchImpl: recordingFetch(200, doc).fetchImpl }), doc);
});

test('the script reads the registry only through fetchRegistryDocument', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'publish.mjs'), 'utf8');
  assert.doesNotMatch(script, /\bfetch\s*\(/, 'publish.mjs calls fetch directly');
  assert.match(script, /fetchRegistryDocument\(/);
});

// ---- the CHANGELOG heading ----

test('the expected heading is the version, an em dash, and the date', () => {
  assert.equal(expectedHeading('0.13.0', '2026-09-27'), '## 0.13.0 — 2026-09-27');
});

test('the heading form matches the existing release headings', () => {
  const vc = readFileSync(join(ROOT, 'packages/verify-core/CHANGELOG.md'), 'utf8');
  assert.ok(vc.split('\n').includes(expectedHeading('0.12.0', '2026-09-24')), 'verify-core 0.12.0 heading form changed');
});

test('the CHANGELOG check passes only the version dated today, as the first ## heading', () => {
  const log = '# Changelog\n\nIntro.\n\n## 0.13.0 — 2026-09-27\n\n- x\n\n## 0.12.0 — 2026-09-24\n';
  assert.equal(changelogHeadingProblem(log, '0.13.0', '2026-09-27'), null);
  assert.match(changelogHeadingProblem(log, '0.13.0', '2026-09-28'), /not "## 0\.13\.0 — 2026-09-28"/, 'a heading dated another day passed');
  assert.match(changelogHeadingProblem(log, '0.14.0', '2026-09-27'), /first heading is "## 0\.13\.0/);
  assert.match(changelogHeadingProblem('# C\n\n## Unreleased\n\n## 0.13.0 — 2026-09-27\n', '0.13.0', '2026-09-27'), /"## Unreleased"/);
  assert.match(changelogHeadingProblem('## 0.13.0 - 2026-09-27\n', '0.13.0', '2026-09-27'), /not/, 'a hyphen passed for the em dash');
  assert.match(changelogHeadingProblem('# nothing\n', '0.13.0', '2026-09-27'), /"\(none\)"/);
});

test('the local date is YYYY-MM-DD in local time', () => {
  assert.equal(localDate(new Date(2026, 8, 27, 23, 59)), '2026-09-27');
  assert.equal(localDate(new Date(2026, 0, 5, 0, 0)), '2026-01-05');
});

// ---- the range check ----

test('a 0.x caret admits patches and excludes the next minor', () => {
  assert.equal(rangeAdmits('^0.12.0', '0.12.0').admits, true);
  assert.equal(rangeAdmits('^0.12.0', '0.12.3').admits, true);
  assert.equal(rangeAdmits('^0.12.0', '0.13.0').admits, false, 'a range that excludes the new version passed');
  assert.equal(rangeAdmits('^0.7.0', '0.8.0').admits, false);
  assert.equal(rangeAdmits('^0.13.0', '0.13.0').admits, true);
  assert.equal(rangeAdmits('^0.13.0', '0.12.9').admits, false);
  assert.equal(rangeAdmits('^0.0.3', '0.0.4').admits, false);
  assert.equal(rangeAdmits('^1.2.0', '1.9.0').admits, true);
  assert.equal(rangeAdmits('^1.2.0', '2.0.0').admits, false);
  assert.equal(rangeAdmits('~0.13.0', '0.13.4').admits, true);
  assert.equal(rangeAdmits('~0.13.0', '0.14.0').admits, false);
  assert.equal(rangeAdmits('0.13.0', '0.13.0').admits, true);
  assert.equal(rangeAdmits('0.13.0', '0.13.1').admits, false);
  assert.match(rangeAdmits('^0.12.0', '0.13.0').reason, /"\^0\.12\.0" excludes 0\.13\.0/);
});

test('a range form the check does not read fails closed', () => {
  for (const r of ['*', '>=0.12.0', '0.x', 'workspace:*', '^0.12', 'latest', '^0.12.0 || ^0.13.0']) {
    const res = rangeAdmits(r, '0.13.0');
    assert.equal(res.admits, false, r);
    assert.match(res.reason, /not a range form/, r);
  }
  assert.equal(rangeAdmits('^0.13.0', '0.13.0-rc.1').admits, false);
});

test('the range check names each in-repo range that excludes a version being published', () => {
  const ws = [
    { path: 'packages/produce-core', manifest: { dependencies: { '@typedstandards/verify-core': '^0.12.0', '@noble/curves': '^2.2.0' } } },
    { path: 'apps/web', manifest: { dependencies: { '@typedstandards/verify-core': '^0.13.0' }, devDependencies: { '@typedstandards/produce-core': '^0.7.0' } } },
  ];
  const published = { '@typedstandards/verify-core': '0.13.0', '@typedstandards/produce-core': '0.8.0' };
  assert.deepEqual(rangeProblems(ws, published), [
    'packages/produce-core dependencies @typedstandards/verify-core: "^0.12.0" excludes 0.13.0',
    'apps/web devDependencies @typedstandards/produce-core: "^0.7.0" excludes 0.8.0',
  ]);
  const fixed = structuredClone(ws);
  fixed[0].manifest.dependencies['@typedstandards/verify-core'] = '^0.13.0';
  fixed[1].manifest.devDependencies['@typedstandards/produce-core'] = '^0.8.0';
  assert.deepEqual(rangeProblems(fixed, published), []);
});

test('the in-repo ranges the check reads are the seven: the five D12 names and host-core\'s two', () => {
  const dirs = ['packages', 'apps'].flatMap((p) =>
    readdirSync(join(ROOT, p)).map((d) => `${p}/${d}`).filter((d) => existsSync(join(ROOT, d, 'package.json'))),
  );
  const ws = dirs.map((path) => ({ path, manifest: manifestOf(path) }));
  const published = Object.fromEntries(PACKAGES.map((p) => [p.name, manifestOf(p.dir).version]));
  const edges = inRepoRanges(ws, published).map((e) => `${e.from} ${e.field} ${e.dep}`).sort();
  assert.deepEqual(edges, [
    'apps/web dependencies @typedstandards/verify-core',
    'apps/web devDependencies @typedstandards/produce-core',
    'packages/cli dependencies @typedstandards/produce-core',
    'packages/cli dependencies @typedstandards/verify-core',
    'packages/host-core dependencies @typedstandards/produce-core',
    'packages/host-core dependencies @typedstandards/verify-core',
    'packages/produce-core dependencies @typedstandards/verify-core',
  ]);
});

// ---- the package order ----

test('the packages publish verify-core, then produce-core, then cli, then host-core', () => {
  assert.deepEqual(PACKAGES.map((p) => p.name), ['@typedstandards/verify-core', '@typedstandards/produce-core', '@typedstandards/cli', '@typedstandards/host-core']);
  for (const p of PACKAGES) assert.equal(manifestOf(p.dir).name, p.name);
  assert.ok(Object.isFrozen(PACKAGES));
});

test('each package publishes after every in-repo package it depends on', () => {
  const index = new Map(PACKAGES.map((p, i) => [p.name, i]));
  for (const [i, p] of PACKAGES.entries()) {
    for (const dep of Object.keys(manifestOf(p.dir).dependencies ?? {})) {
      if (index.has(dep)) assert.ok(index.get(dep) < i, `${p.name} publishes before its dependency ${dep}`);
    }
  }
});

// ---- the rest ----

test('npm publish takes --dry-run only in dry-run mode', () => {
  assert.deepEqual(publishArgs(true), ['publish', '--dry-run']);
  assert.deepEqual(publishArgs(false), ['publish']);
});

test('--merged must be a full 40-hex SHA', () => {
  assert.equal(isFullSha('64ee4188e274be49232dd13d86cdfbe6cdf4306a'), true);
  assert.equal(isFullSha('64ee418'), false);
  assert.equal(isFullSha('64EE4188E274BE49232DD13D86CDFBE6CDF4306A'), false);
  assert.equal(isFullSha('HEAD'), false);
  assert.equal(isFullSha(undefined), false);
});

test('the pack check names files outside "files"', () => {
  const files = ['dist', 'README.md', 'CHANGELOG.md', 'LICENSE'];
  assert.deepEqual(filesOutside(['package.json', 'dist/index.js', 'README.md', 'LICENSE', 'CHANGELOG.md'], files), []);
  assert.deepEqual(filesOutside(['package.json', 'dist/index.js', 'scripts/publish.mjs', 'distx/a.js'], files), ['scripts/publish.mjs', 'distx/a.js']);
});

test('the read-back compares version, ranges, bin and integrity', () => {
  const manifest = {
    name: '@typedstandards/cli',
    version: '0.2.0',
    bin: { typedstandards: './dist/bin/main.js' },
    dependencies: { '@typedstandards/verify-core': '^0.13.0', '@typedstandards/produce-core': '^0.8.0' },
    devDependencies: { typescript: '^5.9.3' },
  };
  const published = {
    version: '0.2.0',
    bin: { typedstandards: 'dist/bin/main.js' },
    dependencies: { '@typedstandards/produce-core': '^0.8.0', '@typedstandards/verify-core': '^0.13.0' },
    dist: { integrity: 'sha512-AAA' },
  };
  assert.deepEqual(readBackProblems(published, manifest, 'sha512-AAA'), []);
  assert.match(readBackProblems(published, manifest, 'sha512-BBB').join(), /dist\.integrity sha512-AAA is not the local pack's sha512-BBB/);
  assert.match(readBackProblems({ ...published, version: '0.1.0' }, manifest, 'sha512-AAA').join(), /version 0\.1\.0/);
  assert.match(
    readBackProblems({ ...published, dependencies: { '@typedstandards/verify-core': '^0.12.0', '@typedstandards/produce-core': '^0.8.0' } }, manifest, 'sha512-AAA').join(),
    /dependencies/,
  );
  assert.match(readBackProblems({ ...published, bin: { other: 'x.js' } }, manifest, 'sha512-AAA').join(), /bin/);
  assert.match(readBackProblems(published, manifest, undefined).join(), /no integrity/);
  const core = { name: '@typedstandards/verify-core', version: '0.13.0', dependencies: { canonicalize: '^3.0.0' } };
  assert.deepEqual(readBackProblems({ version: '0.13.0', dependencies: { canonicalize: '^3.0.0' }, dist: { integrity: 'sha512-C' } }, core, 'sha512-C'), []);
});

test('bin normalization', () => {
  assert.deepEqual(normalizeBin('./dist/bin/main.js', '@typedstandards/cli'), { cli: 'dist/bin/main.js' });
  assert.deepEqual(normalizeBin(undefined, 'x'), {});
});

test('the wait backs off and sums to about five minutes by default', () => {
  const d = waitDelays();
  assert.equal(d.reduce((a, b) => a + b, 0), 300);
  for (let i = 1; i < d.length - 1; i++) assert.ok(d[i] >= d[i - 1], 'the delays do not back off');
  assert.deepEqual(waitDelays(0), []);
  assert.deepEqual(waitDelays(12), [5, 7]);
});

test('a stop message is one line', () => {
  assert.equal(oneLine('a\n b\r\nc'), 'a; b; c');
});

// ---- #125 D13: the registry is read first; the heading check covers only unpublished versions ----

const VC = '@typedstandards/verify-core';
const PC = '@typedstandards/produce-core';
const CLI = '@typedstandards/cli';
const HOST = '@typedstandards/host-core';
const FOUR = [VC, PC, CLI, HOST].map((name) => ({ name, dir: `packages/${name.split('/')[1]}` }));
const VERSIONS = { [VC]: { version: '0.13.0' }, [PC]: { version: '0.8.0' }, [CLI]: { version: '0.2.0' }, [HOST]: { version: '0.1.0' } };
/** A registry package document listing `versions`. */
const docListing = (...versions) => ({ versions: Object.fromEntries(versions.map((v) => [v, { version: v }])) });
const namesOf = (packages) => packages.map((p) => p.name);

test('the CHANGELOG heading check covers only a version the registry does not show', () => {
  const docs = {
    [VC]: docListing('0.12.0', '0.13.0'),
    [PC]: docListing('0.7.0', '0.8.0'),
    [CLI]: docListing('0.1.0'),
    [HOST]: null,
  };
  assert.deepEqual(namesOf(headingCheckPackages(FOUR, VERSIONS, docs)), [CLI, HOST], 'a listed version was checked, or a 404 or an unlisted version was not');
  const allListed = { [VC]: docListing('0.13.0'), [PC]: docListing('0.8.0'), [CLI]: docListing('0.2.0'), [HOST]: docListing('0.1.0') };
  assert.deepEqual(headingCheckPackages(FOUR, VERSIONS, allListed), []);
  const none = { [VC]: null, [PC]: null, [CLI]: null, [HOST]: null };
  assert.deepEqual(namesOf(headingCheckPackages(FOUR, VERSIONS, none)), [VC, PC, CLI, HOST], 'the order changed');
  assert.deepEqual(namesOf(headingCheckPackages(FOUR, VERSIONS, { ...allListed, [HOST]: docListing('0.0.1') })), [HOST]);
});

test('the heading-check scope fails closed on a package the registry was not read for', () => {
  const read = { [VC]: docListing('0.13.0'), [PC]: docListing('0.8.0'), [CLI]: docListing('0.2.0') };
  assert.throws(() => headingCheckPackages(FOUR, VERSIONS, read), /host-core/);
  assert.throws(() => headingCheckPackages(FOUR, { ...VERSIONS, [HOST]: {} }, { ...read, [HOST]: null }), /host-core/);
});

test('a registry read fails closed: a non-OK answer other than 404, a network error, or a malformed body throws', async () => {
  const read = (fetchImpl) => fetchRegistryDocument(HOST, { fetchImpl });
  await assert.rejects(read(recordingFetch(500).fetchImpl), /500/);
  await assert.rejects(read(recordingFetch(403).fetchImpl), /403/);
  await assert.rejects(read(async () => { throw new TypeError('fetch failed'); }), /fetch failed/);
  const notJson = async () => ({ status: 200, ok: true, json: async () => { throw new SyntaxError('Unexpected token < in JSON at position 0'); } });
  await assert.rejects(read(notJson), /JSON/);
  for (const body of [null, [], 'x', 42, {}, { versions: null }, { versions: [] }, { versions: 'x' }]) {
    await assert.rejects(read(recordingFetch(200, body).fetchImpl), /malformed/, `a 200 with ${JSON.stringify(body)} read as a document`);
  }
});

test('main() reads the registry before the CHANGELOG check, and the check takes its scope from that read', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'publish.mjs'), 'utf8');
  const main = script.slice(script.indexOf('async function main()'));
  const read = main.search(/\bregistryDocument\(/);
  const scope = main.search(/\bheadingCheckPackages\(/);
  const headings = main.search(/\bcheckChangelogs\(/);
  assert.ok(headings > 0, 'main() no longer calls checkChangelogs');
  assert.ok(read >= 0 && read < headings, 'main() checks the CHANGELOG headings before it reads the registry');
  assert.ok(scope > read && scope < headings, 'the heading check does not take its scope from the registry read');
});

test('the script states no fixed package count: its closing lines count PACKAGES', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'publish.mjs'), 'utf8');
  assert.doesNotMatch(script, /\b(all|the) three\b/, 'a line still says "three"');
  assert.match(script, /PACKAGES\.length/);
});

// ---- #174: a version already on npm is read back as what a consumer installs ----

const utf8 = (s) => new TextEncoder().encode(s);
const pkgJsonBytes = (manifest) => utf8(`${JSON.stringify(manifest, null, 2)}\n`);
/** A tarball's files, path → bytes, as the read-back compares them. */
const tarballOf = (manifest, { index = 'export {};\n', extra = {} } = {}) =>
  new Map([
    ['package.json', pkgJsonBytes(manifest)],
    ['dist/index.js', utf8(index)],
    ['LICENSE', utf8('MIT\n')],
    ...Object.entries(extra).map(([p, s]) => [p, utf8(s)]),
  ]);
const RELEASED = {
  name: '@typedstandards/produce-core',
  version: '0.9.1',
  files: ['dist', 'LICENSE'],
  dependencies: { '@typedstandards/verify-core': '^0.15.0' },
  devDependencies: { typescript: '^5.9.3', '@typescript-eslint/parser': '^8.72.0' },
};
/** RELEASED after a devDependency-only bump on main. */
const DEV_BUMPED = { ...RELEASED, devDependencies: { typescript: '^6.0.3', '@typescript-eslint/parser': '^8.72.1' } };
const RELEASED_DOC = { version: '0.9.1', dependencies: RELEASED.dependencies, dist: { integrity: 'sha512-PUBLISHED' } };

test('a devDependency-only drift on a version already on npm reads back clean (#174)', () => {
  const contents = { published: tarballOf(RELEASED), local: tarballOf(DEV_BUMPED) };
  assert.deepEqual(readBackProblems(RELEASED_DOC, DEV_BUMPED, 'sha512-LOCAL', contents), []);
});

test('a drift in a shipped file, in the file set, or in package.json beyond devDependencies still stops (#174)', () => {
  const read = (local, opts) => readBackProblems(RELEASED_DOC, local, 'sha512-LOCAL', { published: tarballOf(RELEASED), local: tarballOf(local, opts) }).join('; ');
  assert.match(read(DEV_BUMPED, { index: 'export const x = 1;\n' }), /dist\/index\.js/, 'a changed shipped file passed');
  assert.match(read(DEV_BUMPED, { extra: { 'dist/new.js': 'export {};\n' } }), /dist\/new\.js/, 'a file only the local pack has passed');
  const fewer = { published: tarballOf(RELEASED, { extra: { 'dist/old.js': '' } }), local: tarballOf(DEV_BUMPED) };
  assert.match(readBackProblems(RELEASED_DOC, DEV_BUMPED, 'sha512-LOCAL', fewer).join(), /dist\/old\.js/, 'a file only the published tarball has passed');
  assert.match(read({ ...DEV_BUMPED, files: ['dist'] }), /package\.json.*\bfiles\b/, 'a package.json change outside devDependencies passed');
});

test('a drift in a dependencies range still stops on a version already on npm (#174)', () => {
  const local = { ...DEV_BUMPED, dependencies: { '@typedstandards/verify-core': '^0.16.0' } };
  const problems = readBackProblems(RELEASED_DOC, local, 'sha512-LOCAL', { published: tarballOf(RELEASED), local: tarballOf(local) });
  assert.match(problems.join('; '), /the published dependencies/);
});

test('without the tarballs, as for a version the run publishes, the integrity still decides (#174)', () => {
  assert.match(readBackProblems(RELEASED_DOC, DEV_BUMPED, 'sha512-LOCAL').join(), /dist\.integrity sha512-PUBLISHED is not the local pack's sha512-LOCAL/);
});

test('main() reads back a version it publishes by its integrity, and a version already on npm by the first read (#174)', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'publish.mjs'), 'utf8');
  const main = script.slice(script.indexOf('async function main()'));
  const calls = [...main.matchAll(/\breadBack\(pkg, [^)]*\)/g)].map((m) => m[0]);
  assert.deepEqual(calls, [
    'readBack(pkg, manifests[pkg.name], waitSeconds, onNpmAtStart[pkg.name])',
    'readBack(pkg, manifest, waitSeconds, versionOnRegistry(docs[pkg.name], manifest.version)',
    'readBack(pkg, manifest, waitSeconds, false)',
  ]);
  const published = main.slice(main.indexOf('npmPublish(pkg, false)'));
  assert.ok(published.indexOf('readBack(pkg, manifest, waitSeconds, false)') >= 0, 'the read-back after npm publish is not the integrity one');
});

/** A gzipped POSIX ustar archive of `entries`, as `npm pack` writes one: { path, body?, type?, prefix? }. */
function tgzOf(entries) {
  const blocks = [];
  for (const { path, body = '', type = '0', prefix = '' } of entries) {
    const bytes = Buffer.from(body);
    const header = Buffer.alloc(512);
    header.write(path, 0, 100);
    header.write('0000644\0', 100);
    header.write('0000000\0', 108);
    header.write('0000000\0', 116);
    header.write(`${bytes.length.toString(8).padStart(11, '0')}\0`, 124);
    header.write('00000000000\0', 136);
    header.write('        ', 148);
    header.write(type, 156);
    header.write('ustar\u000000', 257);
    header.write(prefix, 345, 155);
    let sum = 0;
    for (const b of header) sum += b;
    header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
    blocks.push(header, bytes, Buffer.alloc((512 - (bytes.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(blocks));
}

/** One pax record: its length counts the whole record, the length's own digits included. */
function paxRecord(key, value) {
  const rest = ` ${key}=${value}\n`;
  let n = Buffer.byteLength(rest) + 1;
  while (String(n).length + Buffer.byteLength(rest) !== n) n += 1;
  return `${n}${rest}`;
}

const text = (files) => Object.fromEntries([...files].map(([p, b]) => [p, Buffer.from(b).toString('utf8')]));

test('tarFiles reads files under the top directory, skips directories, and honours a ustar prefix and a pax path (#174)', () => {
  const long = `dist/${'a'.repeat(120)}.js`;
  const files = tarFiles(
    tgzOf([
      { path: 'package/', type: '5' },
      { path: 'package/package.json', body: '{"name":"x"}\n' },
      { path: 'index.js', prefix: 'package/dist', body: 'export {};\n' },
      { path: 'PaxHeader', type: 'x', body: paxRecord('path', `package/${long}`) },
      { path: 'package/dist/aaaa.js', body: 'long\n' },
      { path: 'package/empty.txt' },
    ]),
  );
  assert.deepEqual(text(files), { 'package.json': '{"name":"x"}\n', 'dist/index.js': 'export {};\n', [long]: 'long\n', 'empty.txt': '' });
});

test('tarFiles fails closed on a link, a path outside the top directory, a duplicate, a bad checksum, or a truncated archive (#174)', () => {
  assert.throws(() => tarFiles(tgzOf([{ path: 'package/bin', type: '2' }])), /type "2"/);
  assert.throws(() => tarFiles(tgzOf([{ path: 'package/hard', type: '1' }])), /type "1"/);
  assert.throws(() => tarFiles(tgzOf([{ path: 'package.json', body: '{}' }])), /not a file under a top directory/);
  assert.throws(() => tarFiles(tgzOf([{ path: 'package/../x', body: '' }])), /not a file under a top directory/);
  assert.throws(() => tarFiles(tgzOf([{ path: 'package/a', body: '1' }, { path: 'other/a', body: '2' }])), /a twice/);
  const raw = gunzipSync(tgzOf([{ path: 'package/a', body: 'x' }]));
  raw[0] ^= 1;
  assert.throws(() => tarFiles(gzipSync(raw)), /checksum/);
  assert.throws(() => tarFiles(gzipSync(gunzipSync(tgzOf([{ path: 'package/a', body: 'x' }])).subarray(0, 512))), /truncated|end-of-archive/);
  assert.throws(() => tarFiles(tgzOf([{ path: 'PaxHeader', type: 'x', body: paxRecord('size', '1') }, { path: 'package/a' }])), /size/);
});

test('tarFiles reads a real npm pack: the paths npm lists, and the bytes on disk (#174)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'publish-test-pack-'));
  try {
    const pkgDir = join(ROOT, 'packages', 'verify-core');
    const r = spawnSync('npm', ['pack', '--no-update-notifier', '--json', '--pack-destination', dir], { cwd: pkgDir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const [entry] = JSON.parse(r.stdout);
    const bytes = readFileSync(join(dir, entry.filename));
    assert.equal(sha512Integrity(bytes), entry.integrity, 'sha512Integrity is not the integrity npm reports');
    const files = tarFiles(bytes);
    assert.deepEqual([...files.keys()].sort(), entry.files.map((f) => f.path).sort());
    for (const [path, content] of files) assert.ok(Buffer.from(content).equals(readFileSync(join(pkgDir, path))), `${path} is not the file on disk`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('installedContentProblems compares package.json as JSON, devDependencies set aside (#174)', () => {
  const reordered = utf8(JSON.stringify({ devDependencies: { typescript: '^6.0.3' }, version: '0.9.1', name: RELEASED.name, files: RELEASED.files, dependencies: RELEASED.dependencies }));
  const local = new Map([...tarballOf(RELEASED)].map(([p, b]) => [p, p === 'package.json' ? reordered : b]));
  assert.deepEqual(installedContentProblems(tarballOf(RELEASED), local), [], 'key order or whitespace in package.json stopped the read-back');
  const broken = new Map([...local].map(([p, b]) => [p, p === 'package.json' ? utf8('{') : b]));
  assert.match(installedContentProblems(tarballOf(RELEASED), broken).join(), /does not parse/);
  const noManifest = tarballOf(RELEASED);
  noManifest.delete('package.json');
  assert.match(installedContentProblems(tarballOf(RELEASED), noManifest).join(), /published tarball has files the local pack does not: package\.json/);
});

const TARBALL_DIST = (bytes) => ({ tarball: 'https://registry.npmjs.org/@typedstandards/produce-core/-/produce-core-0.9.1.tgz', integrity: sha512Integrity(bytes) });

test('the published tarball is read with no-cache and a fresh ?t=, and checked against dist.integrity (#174)', async () => {
  const bytes = tgzOf([{ path: 'package/package.json', body: '{}' }]);
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return { status: 200, ok: true, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) };
  };
  const got = await fetchPublishedTarball(TARBALL_DIST(bytes), { fetchImpl, now: () => 179000000123 });
  assert.ok(Buffer.from(got).equals(bytes));
  const u = new URL(calls[0].url);
  assert.equal(u.origin + u.pathname, 'https://registry.npmjs.org/@typedstandards/produce-core/-/produce-core-0.9.1.tgz');
  assert.equal(u.searchParams.get('t'), '179000000123');
  assert.equal(new Headers(calls[0].init.headers).get('cache-control'), 'no-cache');
  const other = tgzOf([{ path: 'package/package.json', body: '{"x":1}' }]);
  await assert.rejects(fetchPublishedTarball(TARBALL_DIST(other), { fetchImpl }), /hashes to .*, not dist\.integrity/, 'bytes that are not dist.integrity passed');
});

test('the published tarball read fails closed: a URL off the registry, a bad integrity, or a non-OK answer (#174)', async () => {
  const bytes = tgzOf([{ path: 'package/package.json', body: '{}' }]);
  const ok = async () => ({ status: 200, ok: true, arrayBuffer: async () => bytes });
  await assert.rejects(fetchPublishedTarball({ ...TARBALL_DIST(bytes), tarball: 'https://example.com/produce-core-0.9.1.tgz' }, { fetchImpl: ok }), /not on https:\/\/registry\.npmjs\.org/);
  await assert.rejects(fetchPublishedTarball({ ...TARBALL_DIST(bytes), integrity: 'sha1-abc' }, { fetchImpl: ok }), /not one sha512/);
  await assert.rejects(fetchPublishedTarball({ ...TARBALL_DIST(bytes), integrity: undefined }, { fetchImpl: ok }), /not one sha512/);
  await assert.rejects(fetchPublishedTarball(undefined, { fetchImpl: ok }), /not on/);
  await assert.rejects(fetchPublishedTarball(TARBALL_DIST(bytes), { fetchImpl: recordingFetch(404).fetchImpl }), /404/);
  await assert.rejects(fetchPublishedTarball(TARBALL_DIST(bytes), { fetchImpl: async () => { throw new TypeError('fetch failed'); } }), /fetch failed/);
});

test('the script reads a published tarball only through fetchPublishedTarball (#174)', () => {
  const script = readFileSync(join(ROOT, 'scripts', 'publish.mjs'), 'utf8');
  assert.doesNotMatch(script, /\bfetch\s*\(/, 'publish.mjs calls fetch directly');
  assert.match(script, /fetchPublishedTarball\(published\.dist\)/);
});
