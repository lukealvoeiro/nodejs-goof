'use strict';

// Hard-coded admin credentials: mongoose-db.js seeds admin@snyk.io with the
// password published in the repository, so anyone can log in as admin.

const { test, before } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { post } = require('./helpers/http');

const configured = crypto.randomBytes(12).toString('hex');
process.env.ADMIN_PASSWORD = configured;
const { startApp } = require('./helpers/app');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let app;

before(async () => {
  app = await startApp();
  // mongoose-db.js seeds the admin asynchronously.
  for (let i = 0; i < 40 && app.models.User.store.length === 0; i++) await sleep(25);
});

test('the published default admin password does not log in', async () => {
  const res = await post(app.baseUrl, '/login', { username: 'admin@snyk.io', password: 'SuperSecretPassword' });
  assert.strictEqual(res.status, 401);
});

test('the admin password comes from ADMIN_PASSWORD', async () => {
  const res = await post(app.baseUrl, '/login', { username: 'admin@snyk.io', password: configured });
  assert.strictEqual(res.status, 302);
  assert.strictEqual(res.headers.get('location'), '/admin');
});

test('no stored user has the published password', () => {
  assert.ok(!app.models.User.store.some((u) => u.password === 'SuperSecretPassword'));
});
