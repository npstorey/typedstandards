// The site's specification link names the revision the hub tagged in
// npstorey/civic-ai-tools, `v0.1.20-typed-standards-spec`, in its version and in its
// address (first R2, typedstandards#188, at v0.1.18; moved to v0.1.20 in S6, hub
// civic-ai-tools#346). The version is the one the specification's own title block
// carries at that tag ("Version: v0.1.20"), and the address pins the tag, so the text
// the link opens is the revision the site names (site-config.ts, SPECIFICATION).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SPECIFICATION } from './site-config.ts';

const TAG = 'v0.1.20-typed-standards-spec';

test('R2: the specification link names v0.1.20 in its version', () => {
  assert.equal(SPECIFICATION.version, 'v0.1.20');
});

test('R2: the specification link pins the v0.1.20 tag in its address', () => {
  assert.equal(
    SPECIFICATION.url,
    `https://github.com/npstorey/civic-ai-tools/blob/${TAG}/docs/architecture/typed-standards-specification.md`,
  );
});

test('R2: the version and the tag in the address name the same revision', () => {
  const tag = SPECIFICATION.url.match(/\/blob\/(v\d+\.\d+\.\d+)-typed-standards-spec\//)?.[1];
  assert.equal(tag, SPECIFICATION.version);
});
