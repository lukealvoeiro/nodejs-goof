'use strict';
const { test, afterEach } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const root = path.join(__dirname, '..', '..');
const nm = path.join(root, 'node_modules');

function installedVersion(name) {
  return JSON.parse(fs.readFileSync(path.join(nm, name, 'package.json'), 'utf8')).version;
}

function versionAtLeast(actual, wanted) {
  const a = actual.split('-')[0].split('.').map(Number);
  const w = wanted.split('-')[0].split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== w[i]) return a[i] > w[i];
  }
  return true;
}

const pollutionKeys = ['lodashMerge', 'lodashDefaultsDeep', 'lodashSet', 'lodashZip', 'iniPolluted', 'canDelete'];
afterEach(() => {
  for (const key of pollutionKeys) delete Object.prototype[key];
  delete global.lodashVariableInjected;
  delete global.lodashImportsInjected;
});

const _ = require('lodash');

test('lodash merge ignores __proto__ (the /chat canDelete exploit in README)', () => {
  _.merge({}, JSON.parse('{"__proto__": {"canDelete": true, "lodashMerge": 1}}'));
  assert.strictEqual(({}).canDelete, undefined);
  assert.strictEqual(({}).lodashMerge, undefined);
});

test('lodash defaultsDeep ignores constructor.prototype', () => {
  _.defaultsDeep({}, JSON.parse('{"constructor": {"prototype": {"lodashDefaultsDeep": 1}}}'));
  assert.strictEqual(({}).lodashDefaultsDeep, undefined);
});

test('lodash set and zipObjectDeep ignore prototype paths', () => {
  try { _.set({}, '__proto__[lodashSet]', 1); } catch (err) { /* rejecting is fine */ }
  try { _.zipObjectDeep(['constructor.prototype.lodashZip'], [1]); } catch (err) { /* rejecting is fine */ }
  assert.strictEqual(({}).lodashSet, undefined);
  assert.strictEqual(({}).lodashZip, undefined);
});

test('lodash template rejects code in the variable option (CVE-2021-23337)', () => {
  try {
    _.template('', { variable: '){global.lodashVariableInjected=1}; with(obj' })();
  } catch (err) { /* rejecting is fine */ }
  assert.strictEqual(global.lodashVariableInjected, undefined);
});

test('lodash template rejects code in imports key names', () => {
  try {
    _.template('', { imports: { 'x=(global.lodashImportsInjected=1)': undefined } })();
  } catch (err) { /* rejecting is fine */ }
  assert.strictEqual(global.lodashImportsInjected, undefined);
});

// routes/index.js passes the locale column of an imported CSV to moment.locale().
// moment resolves locales with require('./locale/' + name), so a crafted name
// can load any .js file on disk.
function evilLocale(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'goof-locale-'));
  const file = path.join(dir, `${name}.js`);
  fs.writeFileSync(file, `global.${name} = true;`);
  return path.relative(path.join(nm, 'moment', 'locale'), file.replace(/\.js$/, ''));
}

test('moment.locale() does not load a file from a traversal string (CVE-2022-24785)', () => {
  const moment = require('moment');
  const before = moment.locale();
  moment.locale(evilLocale('momentStringTraversal'));
  moment.locale(before);
  assert.strictEqual(global.momentStringTraversal, undefined);
});

test('moment.locale() does not load a file from a non-string locale name', () => {
  const moment = require('moment');
  const before = moment.locale();
  const rel = evilLocale('momentArrayTraversal');
  try { moment.locale([rel]); } catch (err) { /* rejecting is fine */ }
  try { moment.locale({ toString: () => rel }); } catch (err) { /* rejecting is fine */ }
  moment.locale(before);
  assert.strictEqual(global.momentArrayTraversal, undefined);
});

test('moment version has the non-string locale fix', () => {
  assert.ok(versionAtLeast(installedVersion('moment'), '2.31.0'));
});

test('validator isLength counts variation selectors correctly', () => {
  const validator = require('validator');
  assert.ok(versionAtLeast(installedVersion('validator'), '13.15.22'));
  assert.strictEqual(validator.isLength('test\uFE0F\uFE0F\uFE0F', { max: 4 }), false);
  assert.strictEqual(validator.isLength('test', { max: 4 }), true);
});

test('ini used by npmconf does not pollute Object.prototype from a [__proto__] section', () => {
  const iniPath = require.resolve('ini', { paths: [path.join(nm, 'npmconf')] });
  const ini = require(iniPath);
  ini.parse('[__proto__]\niniPolluted = yes\n');
  assert.strictEqual(({}).iniPolluted, undefined);
});

// npmconf's uninitialized memory exposure only affects Node <= 4, and the
// jquery and ms issues need a browser or timing harness, so these are
// pinned by version.
test('npmconf, jquery, ms and humanize-ms are at fixed versions', () => {
  assert.ok(versionAtLeast(installedVersion('npmconf'), '2.1.3'));
  assert.ok(versionAtLeast(installedVersion('jquery'), '3.5.0'));
  assert.ok(versionAtLeast(installedVersion('ms'), '2.0.0'));
  assert.ok(versionAtLeast(installedVersion('humanize-ms'), '1.2.1'));
});
