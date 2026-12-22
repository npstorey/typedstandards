// `--input -` reads standard input to its end (typedstandards#138), through the
// built program and a real pipe: an in-memory `Io` has no descriptor to read.

import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { BIN, SEED_VARIABLE, cli, fileInput, memoryIo, newSeed, scratch } from './harness.test.ts';

const MIB = 1024 * 1024;
const dir = scratch();
after(() => dir.cleanup());

/** What `sign` prints for a 1.5 MiB file signed inline, its path, and what `verify` answers to that path. */
let bundle: string;
let path: string;
let byPath: ReturnType<typeof cli>;

before(async () => {
  const line = 'one line of a synthetic file, repeated past one mebibyte\n';
  const files = { 'input.json': JSON.stringify(fileInput()), 'large.txt': line.repeat(Math.ceil((1.5 * MIB) / line.length)) };
  // In process: the bundle is larger than the output spawnSync keeps by default.
  const io = memoryIo(files, { [SEED_VARIABLE]: newSeed().b64 });
  assert.equal(await run(['sign', '--input', 'input.json', '--output-file', 'large.txt'], io), EXIT.ok, io.err.join(''));
  bundle = io.out.join('');
  path = dir.write('signed.json', bundle);
  byPath = cli(['verify', '--input', path]);
});

test('PREMISE: the bundle is larger than 1 MiB and verifies when given as a path', () => {
  assert.ok(Buffer.byteLength(bundle) > MIB, `${Buffer.byteLength(bundle)} bytes`);
  assert.equal(byPath.code, EXIT.ok, byPath.err);
  assert.equal(byPath.json()['ok'], true);
});

test('--input - reads a piped document larger than 1 MiB whole: verify answers as it does for the path', () => {
  const piped = cli(['verify', '--input', '-'], { stdin: bundle });
  assert.equal(piped.code, EXIT.ok, piped.err);
  assert.equal(piped.out, byPath.out);
});

test('--input - waits for a writer that pauses before and between its writes', async () => {
  const child = spawn(process.execPath, [BIN, 'verify', '--input', '-'], { env: {}, stdio: 'pipe' });
  let out = '';
  let err = '';
  child.stdout.setEncoding('utf8').on('data', (t: string) => (out += t));
  child.stderr.setEncoding('utf8').on('data', (t: string) => (err += t));
  // A child that gives up early closes the pipe; its exit code and stderr report that.
  child.stdin.on('error', () => {});
  const closed = once(child, 'close');
  const half = Math.floor(bundle.length / 2);
  await delay(300);
  child.stdin.write(bundle.slice(0, half));
  await delay(300);
  child.stdin.end(bundle.slice(half));
  const [code] = (await closed) as [number | null];
  assert.equal(code, EXIT.ok, err);
  assert.equal(out, byPath.out);
});

test('--input - with empty standard input exits 2: the text is not JSON', () => {
  const r = cli(['verify', '--input', '-'], { stdin: '' });
  assert.equal(r.code, EXIT.usage);
  assert.equal(r.out, '');
  assert.equal(r.err, 'typedstandards verify: --input - is not JSON: Unexpected end of JSON input\n');
});
