#!/usr/bin/env node
// The CLI's one Node entry (typedstandards#109 G0 D1): the only file in the
// package that touches the machine. It builds the `Io` the commands in `#core`
// run on, and nothing else. scripts/type-check-universe.test.mjs pins this file
// as its config's whole program and holds its imports to node:fs, node:process,
// node:util and #core.

import { readFileSync, readSync } from 'node:fs';
import process from 'node:process';
import { parseArgs } from 'node:util';
import { run, type ParseArgs } from '#core';

const manifest = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version: string };

/**
 * Standard input, read to its end. Importing `node:process` makes Node create
 * `process.stdin`, which puts a piped descriptor 0 in non-blocking mode, so a read
 * that finds the pipe empty before its writer is done throws EAGAIN, and
 * `readFileSync(0)` gives up there (typedstandards#138). Here EAGAIN means wait and
 * read again; only a read of 0 bytes is the end.
 */
function readStdin(): Uint8Array {
  const chunks: Uint8Array[] = [];
  const buffer = new Uint8Array(65_536);
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  for (;;) {
    let count: number;
    try {
      count = readSync(0, buffer);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EAGAIN') throw err;
      Atomics.wait(sleeper, 0, 0, 5); // sleep 5 ms: nothing ever wakes it
      continue;
    }
    if (count === 0) return new Uint8Array(Buffer.concat(chunks));
    chunks.push(buffer.slice(0, count));
  }
}

process.exitCode = await run(process.argv.slice(2), {
  env: process.env,
  // `-` is standard input.
  readFile: (path) => (path === '-' ? readStdin() : new Uint8Array(readFileSync(path))),
  stdout: (text) => void process.stdout.write(text),
  stderr: (text) => void process.stderr.write(text),
  parseArgs: parseArgs as ParseArgs,
  now: () => new Date(),
  uuid: () => globalThis.crypto.randomUUID(),
  version: manifest.version,
});
