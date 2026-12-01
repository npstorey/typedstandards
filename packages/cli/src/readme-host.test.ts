// The README's "A host's declaration" section documents the commands a host runs
// (hub ADR-0040 §C, §F). This test runs them as written: the section's JSON input,
// then each command line of its two sh blocks, in a scratch directory, with the
// built bin standing in for `typedstandards`. The only text it supplies is the
// withdrawal's input, which the section describes in prose.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { BIN, SEED_VARIABLE, newSeed, scratch } from './harness.test.ts';

const README = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
const HEADING = "## A host's declaration";

/** The section's text, from its heading to the next second-level heading. */
function section(): string {
  const start = README.indexOf(`\n${HEADING}\n`);
  assert.ok(start >= 0, `the README has a "${HEADING}" section`);
  const rest = README.slice(start + 1);
  const end = rest.indexOf('\n## ', HEADING.length);
  return end >= 0 ? rest.slice(0, end) : rest;
}

/** The fenced blocks of one language, in order, their indentation removed. */
function blocks(text: string, lang: string): string[] {
  const out: string[] = [];
  const fence = new RegExp(`^( *)\`\`\`${lang}\\n([\\s\\S]*?)^\\1\`\`\`$`, 'gm');
  for (const m of text.matchAll(fence)) {
    const indent = m[1].length;
    out.push(m[2].split('\n').map((line) => line.slice(indent)).join('\n'));
  }
  return out;
}

/** One sh block's commands: continuations joined, a trailing comment dropped. */
function commands(block: string): string[] {
  return block
    .replace(/\\\n\s*/g, '')
    .split('\n')
    .map((line) => line.replace(/\s+#.*$/, '').trim())
    .filter((line) => line.length > 0);
}

/** Run one documented command line in `dir`: `typedstandards <args> [> file]`. */
function runLine(line: string, dir: string, env: Record<string, string>): { code: number | null; out: string; err: string } {
  const [command, redirect] = line.split(/\s+>\s+/);
  const [program, ...args] = command.split(/\s+/);
  assert.equal(program, 'typedstandards', line);
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd: dir, env: { ...env }, encoding: 'utf8' });
  if (redirect !== undefined && r.status === 0) writeFileSync(join(dir, redirect), r.stdout);
  return { code: r.status, out: r.stdout, err: r.stderr };
}

test('the README\'s host section runs as written: declare, view and verify, then withdraw, view and verify read withdrawn', () => {
  const text = section();
  const [input] = blocks(text, 'json');
  assert.ok(input, 'the section gives the declaration\'s input');
  const sh = blocks(text, 'sh');
  assert.equal(sh.length, 2, 'two command blocks: making the file, and withdrawing');
  const [make, withdrawal] = sh.map(commands);
  assert.deepEqual(make.map((l) => l.split(/\s+/)[1]), ['declare', 'view', 'verify']);
  assert.deepEqual(withdrawal.map((l) => l.split(/\s+/)[1]), ['withdraw', 'view', 'verify']);

  const dir = scratch();
  try {
    const env = { [SEED_VARIABLE]: newSeed().b64 };
    dir.write('host.json', input);
    for (const line of make) {
      const r = runLine(line, dir.dir, env);
      assert.equal(r.code, 0, `${line}\n${r.err}`);
    }
    const served = JSON.parse(readFileSync(join(dir.dir, 'typed-host.json'), 'utf8')) as Record<string, unknown>;
    assert.equal(served['type'], 'content/host/v1');
    assert.ok(typeof served['trustRegistryUrl'] === 'string');
    assert.ok(typeof served['package'] === 'object');

    // The withdrawal's input, as the section describes it.
    const declaration = JSON.parse(readFileSync(join(dir.dir, 'declaration.json'), 'utf8')) as {
      envelopeHash: string;
      package: { signer: unknown };
    };
    dir.write('withdraw.json', JSON.stringify({ targetNodeId: declaration.envelopeHash, reason: 'No longer listed.', signer: declaration.package.signer }));
    let last = { code: 0 as number | null, out: '', err: '' };
    for (const line of withdrawal) {
      last = runLine(line, dir.dir, env);
      assert.equal(last.code, 0, `${line}\n${last.err}`);
    }
    assert.equal((JSON.parse(last.out) as { lifecycle: { status: string } }).lifecycle.status, 'withdrawn');
  } finally {
    dir.cleanup();
  }
});
