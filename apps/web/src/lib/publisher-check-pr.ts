// The publisher index's check on a pull request (typedstandards#188, phase T2 of
// TS-INDEX), run by `.github/workflows/publisher-check.yml`:
//
//   node --experimental-strip-types apps/web/src/lib/publisher-check-pr.ts <base file> <head file>
//
// It checks the entries the head's declared-hosts file adds to the base's, with
// the fetch the daily check uses, and writes each refusal to the job's summary
// (`GITHUB_STEP_SUMMARY`, or standard output without it). It exits 1 when any
// entry is refused. A base file that does not exist reads as an empty list.

import fs from 'node:fs';
import { registerHooks } from 'node:module';

// `next` has no exports map, so Node's resolver needs the file name of a subpath
// the bundler resolves bare (`lookup-count.ts` imports `next/server`).
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (/^next\/[a-z-]+$/.test(specifier)) return nextResolve(`${specifier}.js`, context);
    return nextResolve(specifier, context);
  },
});

const CHECK_MODULE = './publisher-check.ts';
const { fetchPublic, runPullRequestCheck } = (await import(CHECK_MODULE)) as typeof import('./publisher-check.ts');

const [basePath, headPath] = process.argv.slice(2);
const baseText = basePath && fs.existsSync(basePath) ? fs.readFileSync(basePath, 'utf8') : null;
const headText = fs.readFileSync(headPath, 'utf8');
const { summary, code } = await runPullRequestCheck(baseText, headText, (address) => fetchPublic(address));
if (summary) {
  const out = process.env.GITHUB_STEP_SUMMARY;
  if (out) fs.appendFileSync(out, summary);
  else process.stdout.write(summary);
}
process.exitCode = code;
