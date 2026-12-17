'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const cons = require('consolidate');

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

// Same engine setup as app.js.
cons.dust.helpers = require('dustjs-helpers');

function renderAbout(device) {
  return new Promise((resolve, reject) => {
    cons.dust(path.join(root, 'views', 'about_new.dust'), {
      title: 'Patch TODO List',
      subhead: 'Vulnerabilities at their best',
      device,
      cache: false,
    }, (err, html) => (err ? reject(err) : resolve(html)));
  });
}

test('about page still picks the desktop layout', async () => {
  const desktop = await renderAbout('Desktop');
  assert.match(desktop, /<body style="font-size: medium;/);
  const mobile = await renderAbout('Mobile');
  assert.match(mobile, /<body style="font-size: x-large;/);
});

test('device array from the query string cannot inject code (code injection, exploits/dustjs-exploits.sh)', async () => {
  // ?device[]=Desktop'-(global.dustInjected=1)-'  parses to an array.
  delete global.dustInjected;
  try {
    await renderAbout(["Desktop'-(global.dustInjected=1)-'"]);
  } catch (err) {
    // A render error is fine; executing the payload is not.
  }
  assert.strictEqual(global.dustInjected, undefined);
});

test('device value is HTML-escaped in the page', async () => {
  const html = await renderAbout('<script>alert(1)</script>');
  assert.doesNotMatch(html, /<script>alert/);
  const arr = await renderAbout(['<script>alert(1)</script>']);
  assert.doesNotMatch(arr, /<script>alert/);
});

// The compileBlocks prototype pollution (CVE-2021-4264) needs attacker
// control of template source, so it is pinned by version.
test('dustjs-linkedin is at a version with the prototype pollution fix', () => {
  assert.ok(versionAtLeast(installedVersion('dustjs-linkedin'), '3.0.0'));
});
