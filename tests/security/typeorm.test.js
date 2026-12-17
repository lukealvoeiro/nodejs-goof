'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..');

function installedVersion(name) {
  return JSON.parse(fs.readFileSync(path.join(root, 'node_modules', name, 'package.json'), 'utf8')).version;
}

function versionAtLeast(actual, wanted) {
  const a = actual.split('-')[0].split('.').map(Number);
  const w = wanted.split('-')[0].split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== w[i]) return a[i] > w[i];
  }
  return true;
}

test('typeorm mergeDeep ignores __proto__ keys (CVE-2020-8158)', () => {
  const { OrmUtils } = require(path.join(root, 'node_modules', 'typeorm', 'util', 'OrmUtils.js'));
  try {
    OrmUtils.mergeDeep({}, JSON.parse('{"__proto__": {"pollutedByTypeorm": true}}'));
    assert.strictEqual(({}).pollutedByTypeorm, undefined);
  } finally {
    delete Object.prototype.pollutedByTypeorm;
  }
});

// The orderBy SQL injection and the migration code injection need a live
// database or the CLI to exploit, so these pin the fixed-in versions instead.
test('typeorm is at a version with the orderBy SQL injection and code injection fixes', () => {
  assert.ok(versionAtLeast(installedVersion('typeorm'), '0.3.31'));
});
