'use strict';

// NoSQL injection in POST /login (exploits/nosql-exploits.sh, ns4): a JSON
// body can send a query operator as the password and log in without it.

const { test, before } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { startApp } = require('./helpers/app');
const { post } = require('./helpers/http');

const username = 'nosql-victim@example.com';
const password = crypto.randomBytes(12).toString('hex');
let app;

before(async () => {
  app = await startApp();
  await app.models.User.create({ username, password });
});

test('the right password still logs in', async () => {
  const res = await post(app.baseUrl, '/login', { username, password });
  assert.strictEqual(res.status, 302);
  assert.strictEqual(res.headers.get('location'), '/admin');
});

test('a wrong password is rejected', async () => {
  const res = await post(app.baseUrl, '/login', { username, password: 'wrong' });
  assert.strictEqual(res.status, 401);
});

for (const injected of [{ $gt: '' }, { $ne: 'wrong' }, { $regex: '.*' }, [password]]) {
  test(`password ${JSON.stringify(injected)} does not log in`, async () => {
    const res = await post(app.baseUrl, '/login', { username, password: injected });
    assert.notStrictEqual(res.status, 302, 'login succeeded without the password');
    assert.strictEqual(res.status, 401);
  });
}

test('a query operator as the username does not log in', async () => {
  const res = await post(app.baseUrl, '/login', { username: { $gt: '' }, password: { $gt: '' } });
  assert.notStrictEqual(res.status, 302);
});
