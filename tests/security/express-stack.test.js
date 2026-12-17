'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const path = require('node:path');

const express = require('express');
const st = require('st');

const root = path.join(__dirname, '..', '..');

function atLeast(name, min) {
  const version = require(`${name}/package.json`).version;
  const a = version.split('.').map(Number);
  const b = min.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return [a[i] > b[i], version];
  return [true, version];
}

// Raw request so "%2e%2e" reaches the server untouched (fetch/curl normalise it).
function rawGet(port, urlPath) {
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: urlPath }, (res) => {
      let body = '';
      res.on('data', (d) => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    }).on('error', reject);
  });
}

function startStaticApp(t) {
  const app = express();
  // Same st options as app.js.
  app.use(st({ path: path.join(root, 'public'), url: '/public' }));
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      t.after(() => server.close());
      resolve(server.address().port);
    });
  });
}

test('st: encoded ../ cannot read files outside public/ (F-172)', async (t) => {
  const port = await startStaticApp(t);
  for (const p of ['/public/%2e%2e/package.json', '/public/%2e%2e/%2E%2E/%2e%2e/etc/hostname']) {
    const res = await rawGet(port, p);
    assert.notStrictEqual(res.status, 200, `${p} returned 200`);
    assert.doesNotMatch(res.body, /"name": "goof"/);
  }
});

test('st: files inside public/ are still served', async (t) => {
  const port = await startStaticApp(t);
  const res = await rawGet(port, '/public/css/screen.css');
  assert.strictEqual(res.status, 200);
});

test('express stack is at or above the fixed-in versions', () => {
  const minimums = {
    express: '4.22.3',        // F-124 (qs), F-121..F-123 (path-to-regexp), F-145, F-181, F-200, F-201
    qs: '6.14.1',             // F-041, F-083, F-084 via express/body-parser
    'body-parser': '1.20.9',  // F-022, F-056, F-132
    errorhandler: '1.4.3',    // F-082 (negotiator)
    st: '1.2.2',              // F-172, F-190, F-193 (mime)
    morgan: '1.12.1',         // F-118, F-119, F-120
    'express-session': '1.18.2', // F-133 (cookie), F-187 (on-headers)
    cfenv: '1.2.7',           // F-060, F-156 (underscore)
  };
  for (const [name, min] of Object.entries(minimums)) {
    const [ok, version] = atLeast(name, min);
    assert.ok(ok, `${name} ${version} < ${min}`);
  }
});
