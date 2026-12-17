'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');

const hbs = require('hbs');
const handlebars = hbs.handlebars;

function atLeast(version, min) {
  const a = version.split('.').map(Number);
  const b = min.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return true;
}

// Templates could resolve helpers and paths through Object.prototype
// (F-091 / CVE-2019-19919 family), so a template like this one defined a
// getter on Object.prototype for every object in the process.
const pollutionTemplate =
  '{{#with (lookup this "__proto__")}}{{__defineGetter__ "polluted" valueOf}}{{/with}}';

test('a template cannot pollute Object.prototype', (t) => {
  t.after(() => { delete Object.prototype.polluted; });
  try {
    handlebars.compile(pollutionTemplate)({});
  } catch (e) {
    // Fixed versions may refuse the template; the assertion below is what matters.
  }
  assert.strictEqual({}.polluted, undefined);
});

test('templates cannot read prototype properties of the context', () => {
  const out = handlebars.compile('[{{constructor.name}}][{{__proto__}}][{{lookup this "__proto__"}}]')({});
  assert.strictEqual(out, '[][][]');
});

test('views rendered through the hbs express engine still work', (t, done) => {
  const view = path.join(__dirname, '..', '..', 'views', 'account.hbs');
  const settings = { views: path.dirname(view) };
  hbs.__express(view, { firstname: '<b>Ann</b>', settings, cache: false }, (err, html) => {
    assert.ifError(err);
    assert.match(html, /&lt;b&gt;Ann&lt;\/b&gt;/);
    done();
  });
});

test('installed hbs and handlebars are at or above the fixed-in versions', () => {
  const hbsVersion = require('hbs/package.json').version;
  const hbVersion = require(require.resolve('handlebars/package.json', { paths: [path.dirname(require.resolve('hbs'))] })).version;
  // hbs 4.3.0 fixes F-046; handlebars 4.7.10 fixes F-006 and F-182.
  assert.ok(atLeast(hbsVersion, '4.4.0'), `hbs ${hbsVersion} < 4.4.0`);
  assert.ok(atLeast(hbVersion, '4.7.10'), `handlebars ${hbVersion} < 4.7.10`);
});
