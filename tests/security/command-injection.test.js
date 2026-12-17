'use strict';

// OS command injection in POST /create (exploits/shell-injection.md): the URL
// of a markdown image is passed to `identify` through a shell.

const { test, before } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { startApp } = require('./helpers/app');
const { post } = require('./helpers/http');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let app;

before(async () => {
  app = await startApp();
});

async function waitForFile(file, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fs.existsSync(file)) return true;
    await sleep(50);
  }
  return fs.existsSync(file);
}

for (const sep of [';', '|', '||', '$(', '`']) {
  test(`shell metacharacter ${sep} in an image URL does not run a command`, async () => {
    const marker = path.join(os.tmpdir(), `goof-cmdi-${crypto.randomBytes(6).toString('hex')}`);
    const close = sep === '$(' ? ')' : sep === '`' ? '`' : '';
    const content = `![alt text](http://127.0.0.1:9/x.png${sep}touch ${marker}${close} "Image todo item")`;
    try {
      const res = await post(app.baseUrl, '/create', { content }, { form: true });
      assert.strictEqual(res.status, 302);
      assert.strictEqual(await waitForFile(marker, 2000), false, `command ran: ${marker} was created`);
    } finally {
      fs.rmSync(marker, { force: true });
    }
  });
}

test('an image todo is still saved', async () => {
  const content = '![alt text](http://127.0.0.1:9/snyk.png "Image todo item")';
  const res = await post(app.baseUrl, '/create', { content }, { form: true });
  assert.strictEqual(res.status, 302);
  assert.ok(app.models.Todo.store.some((t) => String(t.content) === content));
});
