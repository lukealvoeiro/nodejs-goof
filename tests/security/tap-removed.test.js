'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..', '..');
const pkg = require(path.join(root, 'package.json'));
const lock = require(path.join(root, 'package-lock.json'));

// tap@11 pulled in nyc, coveralls, request, istanbul and old cross-spawn,
// form-data, babel-traverse and handlebars; the app never used it.
test('tap is not a runtime dependency', () => {
  assert.strictEqual(pkg.dependencies.tap, undefined);
});

test('lockfile no longer installs tap or its vulnerable subtree', () => {
  const names = Object.keys(lock.packages || {});
  for (const dep of ['tap', 'nyc', 'coveralls', 'babel-traverse']) {
    assert.ok(
      !names.some((p) => p === `node_modules/${dep}` || p.endsWith(`/node_modules/${dep}`)),
      `${dep} should not be in package-lock.json`
    );
  }
});

test('tap is not installed', () => {
  assert.strictEqual(fs.existsSync(path.join(root, 'node_modules', 'tap')), false);
});
