'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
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

// Runs an Express server with express-fileupload in a child process, so a
// parser crash shows up as a dead server instead of killing the test runner.
// The /import route mirrors how routes/index.js reads the uploaded file.
const serverSource = `
  const express = require('express');
  const fileUpload = require('express-fileupload');
  const app = express();
  app.use(fileUpload(JSON.parse(process.env.UPLOAD_OPTS || '{}')));
  app.post('/import', (req, res) => {
    if (!req.files || !req.files.importFile) return res.send('No files were uploaded.');
    const f = req.files.importFile;
    res.json({ name: f.name, isBuffer: Buffer.isBuffer(f.data), text: f.data.toString('ascii') });
  });
  app.post('/nested', (req, res) => {
    res.json({
      objectPrototype: ({}).polluted === undefined ? null : String(({}).polluted),
      toStringFunction: ({}).toString.polluted === undefined ? null : String(({}).toString.polluted),
    });
  });
  app.get('/health', (req, res) => res.send('ok'));
  const server = app.listen(0, '127.0.0.1', () => process.send(server.address().port));
`;

async function withServer(opts, fn) {
  const child = spawn(process.execPath, ['-e', serverSource], {
    cwd: root,
    env: { ...process.env, UPLOAD_OPTS: JSON.stringify(opts) },
    stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
  });
  let exited = false;
  child.on('exit', () => { exited = true; });
  const port = await new Promise((resolve, reject) => {
    child.once('message', resolve);
    child.once('exit', (code) => reject(new Error('server exited early: ' + code)));
  });
  try {
    return await fn(`http://127.0.0.1:${port}`, () => exited);
  } finally {
    child.kill();
  }
}

test('express-fileupload is at a version with the CVE-2020-7699 and file name DoS fixes', () => {
  assert.ok(versionAtLeast(installedVersion('express-fileupload'), '1.1.10'));
});

test('upload handler still receives req.files.importFile.data as a Buffer', async () => {
  await withServer({}, async (base) => {
    const form = new FormData();
    form.append('importFile', new Blob(['buy milk,2020-01-01,en,YYYY\n']), 'todos.csv');
    const res = await fetch(base + '/import', { method: 'POST', body: form });
    assert.deepStrictEqual(await res.json(), {
      name: 'todos.csv',
      isBuffer: true,
      text: 'buy milk,2020-01-01,en,YYYY\n',
    });
  });
});

test('a malformed multipart body does not crash the server (dicer DoS, CVE-2022-24434)', async () => {
  await withServer({}, async (base, hasExited) => {
    const boundary = '----WebKitFormBoundaryoo6vortfDzBsDiro';
    const body = `--${boundary}\r\n Content-Disposition: form-data; name="bildbeschreibung"\r\n\r\n\r\n--${boundary}--`;
    await fetch(base + '/import', {
      method: 'POST',
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      body,
    }).catch(() => {});
    await new Promise((r) => setTimeout(r, 200));
    assert.strictEqual(hasExited(), false, 'server process crashed');
    const health = await fetch(base + '/health');
    assert.strictEqual(await health.text(), 'ok');
  });
});

test('parseNested does not let a field name pollute built-in prototypes (CVE-2020-7699)', async () => {
  await withServer({ parseNested: true }, async (base) => {
    const form = new FormData();
    form.append('__proto__.polluted', 'yes');
    form.append('constructor.prototype.polluted', 'yes');
    form.append('toString.polluted', 'yes');
    form.append('importFile', new Blob(['x']), 'x.txt');
    await fetch(base + '/import', { method: 'POST', body: form });
    const res = await fetch(base + '/nested', { method: 'POST' });
    assert.deepStrictEqual(await res.json(), { objectPrototype: null, toStringFunction: null });
  });
});
