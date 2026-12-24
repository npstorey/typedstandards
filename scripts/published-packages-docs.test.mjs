// Guard: every published package is named in each list of published packages in the
// docs (typedstandards#133). Run: node --test scripts/published-packages-docs.test.mjs
//
// WHAT WAS MEASURED. At 599f651, with four packages published, CLAUDE.md's
// introduction named three, README.md's status note two and its table three. At
// 22d1999 CONTRIBUTING.md's introduction still named two.
//
// WHAT IS PUBLISHED. Each `packages/*/package.json` that is not `private`, read from
// disk: a package is held to every list the moment its manifest is written.
// `NODE_ENTRIES` is not the source, since it holds the Node programs and not the cores.
//
// WHERE THE LISTS ARE. LISTS below, each with an extractor that reads the names in
// that list and nowhere else in the file. An extractor that cannot find its list
// throws, so a list that is moved or renamed fails here and is not skipped.
//
// Blind spots, stated: a new list elsewhere in the docs is not discovered and joins by
// an entry in LISTS; a name in a list that is not a published package is not flagged.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// ---------------------------------------------------------------------------
// Extractors. Each returns the directory names under packages/ that a list names.

/** The packages a passage of prose names, as `packages/<name>` or `@typedstandards/<name>`. */
export function namesInProse(text) {
  return [...new Set([...text.matchAll(/(?:packages|@typedstandards)\/([a-z0-9]+(?:-[a-z0-9]+)*)/g)].map((m) => m[1]))];
}

/** Everything above the first `## ` heading. */
export function introOf(markdown) {
  const end = markdown.search(/^## /m);
  return end === -1 ? markdown : markdown.slice(0, end);
}

/** The blockquote whose text contains `phrase`. */
export function blockquoteWith(markdown, phrase) {
  const found = [...markdown.matchAll(/(?:^>.*(?:\n|$))+/gm)].map((m) => m[0]).find((q) => q.includes(phrase));
  if (!found) throw new Error(`no blockquote contains "${phrase}"`);
  return found;
}

/** The rows of the table whose first header cell is `first`: the header, then the body. */
export function tableRows(markdown, first) {
  const cells = (line) => line.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
  const lines = markdown.split('\n');
  const start = lines.findIndex((l) => l.startsWith('|') && cells(l)[0] === first);
  if (start === -1) throw new Error(`no table's first column is headed "${first}"`);
  const rows = [];
  for (const line of lines.slice(start)) {
    if (!line.startsWith('|')) break;
    rows.push(cells(line));
  }
  return [rows[0], ...rows.slice(2)];
}

/** One package per row, in the first column: a name in another row's description does not count. */
const firstColumn = (markdown, first) => namesInProse(tableRows(markdown, first).slice(1).map((r) => r[0]).join('\n'));

/** One package per column, named bare in the header. */
const headerCells = (markdown, first) => tableRows(markdown, first)[0].slice(1);

export const LISTS = [
  { file: 'CLAUDE.md', list: 'the introduction', read: (md) => namesInProse(introOf(md)) },
  { file: 'CONTRIBUTING.md', list: 'the introduction', read: (md) => namesInProse(introOf(md)) },
  { file: 'README.md', list: 'the repo status note', read: (md) => namesInProse(blockquoteWith(md, 'Repo status')) },
  { file: 'README.md', list: 'the Packages table', read: (md) => firstColumn(md, 'Package') },
  { file: '.claude/rules/purity.md', list: "the per-rule table's columns", read: (md) => headerCells(md, 'Rule') },
];

/** The directory name of every packages/* manifest that is not private. */
export function publishedPackages(root = ROOT) {
  return readdirSync(join(root, 'packages'))
    .filter((dir) => existsSync(join(root, 'packages', dir, 'package.json')))
    .map((dir) => ({ dir, manifest: JSON.parse(readFileSync(join(root, 'packages', dir, 'package.json'), 'utf8')) }))
    .filter(({ manifest }) => manifest.private !== true)
    .map(({ dir, manifest }) => {
      assert.equal(manifest.name, `@typedstandards/${dir}`, 'the lists are read by directory name, so the npm name must end in it');
      return dir;
    })
    .sort();
}

/** The published packages a list leaves out. */
export const missingFrom = (named, published) => published.filter((p) => !named.includes(p));

const read = (file) => readFileSync(join(ROOT, file), 'utf8');

// ---------------------------------------------------------------------------
// The extractors, driven over samples with the answers written out

test('extractors: each reads its own list and nothing outside it, and refuses a file without it', () => {
  const sample = [
    'Holds `packages/a-core` and [`@typedstandards/b`](https://example.org).',
    '',
    '> **Repo status.** [`@typedstandards/c`](packages/c)',
    '> and packages/d.',
    '',
    '## Packages',
    '| Package | Description |',
    '| --- | --- |',
    '| [`packages/e`](packages/e) | over `packages/f` |',
    '',
    '| Rule | g | h-core |',
    '|---|---|---|',
    '| no x | typecheck | lint |',
  ].join('\n');
  assert.deepEqual(namesInProse(introOf(sample)), ['a-core', 'b', 'c', 'd']);
  assert.deepEqual(namesInProse(blockquoteWith(sample, 'Repo status')), ['c', 'd']);
  assert.deepEqual(firstColumn(sample, 'Package'), ['e']);
  assert.deepEqual(headerCells(sample, 'Rule'), ['g', 'h-core']);
  assert.throws(() => blockquoteWith(sample, 'absent'), /no blockquote contains/);
  assert.throws(() => tableRows(sample, 'absent'), /no table's first column/);
});

test('missingFrom reports a published package a list leaves out, and only that', () => {
  assert.deepEqual(missingFrom(['a', 'b', 'extra'], ['a', 'b', 'c']), ['c']);
  assert.deepEqual(missingFrom(['c', 'b', 'a'], ['a', 'b', 'c']), []);
});

// ---------------------------------------------------------------------------
// The real files

test('PREMISE: packages/ holds at least one published package', () => {
  assert.ok(publishedPackages().length > 0);
});

test('every published package is named in each list of published packages in the docs', () => {
  const published = publishedPackages();
  const problems = LISTS.flatMap(({ file, list, read: names }) =>
    missingFrom(names(read(file)), published).map((p) => `${file}, ${list}: does not name ${p}`),
  );
  assert.deepEqual(problems, []);
});
