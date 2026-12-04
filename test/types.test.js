import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SealSession, detect } from '../src/index.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('package.json exports declare existing types and import targets for all subpaths', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  for (const [subpath, target] of Object.entries(pkg.exports)) {
    assert.equal(typeof target, 'object', `${subpath} export must be a conditional object`);
    assert.ok(target.types, `${subpath} must declare types`);
    assert.ok(target.import, `${subpath} must declare import`);
    assert.ok(fs.existsSync(path.join(ROOT, target.types)), `missing types file for ${subpath}: ${target.types}`);
    assert.ok(fs.existsSync(path.join(ROOT, target.import)), `missing import file for ${subpath}: ${target.import}`);
  }
});

test('src/index.d.ts declares SealSession.unseal (not restore) and matches runtime', () => {
  const dts = fs.readFileSync(path.join(ROOT, 'src', 'index.d.ts'), 'utf8');
  assert.match(dts, /unseal\(text:\s*string,\s*opts\?:\s*\{\s*json\?:\s*boolean;\s*strict\?:\s*boolean\s*\}\):\s*string;/);
  assert.doesNotMatch(dts, /\brestore\s*\(/);

  const session = new SealSession();
  const input = 'Contact alice@example.com with sk-ant-api03-secretkey1234567890abcdef';
  const sealed = session.apply(input, detect(input));
  assert.equal(session.unseal(sealed), input);
  assert.equal(session.unseal(sealed, { json: false }), input);
});
