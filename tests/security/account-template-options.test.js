'use strict';

// Template option injection in POST /account_details (README example): the
// whole request body is passed to res.render, so a "layout" field makes hbs
// read and return another file from the server.

const { test, before } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { startApp } = require('./helpers/app');
const { post, sessionCookie } = require('./helpers/http');

const username = 'account-owner@example.com';
const password = crypto.randomBytes(12).toString('hex');
const profile = {
  email: 'admin@snyk.io',
  firstname: 'admin',
  lastname: 'admin',
  country: 'IL',
  phone: '+972551234123',
};
let app;
let cookie;

before(async () => {
  app = await startApp();
  await app.models.User.create({ username, password });
  const res = await post(app.baseUrl, '/login', { username, password });
  cookie = sessionCookie(res);
  assert.ok(cookie, 'login did not set a session cookie');
});

test('a valid profile still renders', async () => {
  const res = await post(app.baseUrl, '/account_details', profile, { cookie });
  assert.strictEqual(res.status, 200);
  const html = await res.text();
  assert.match(html, /Account details for: admin/);
  assert.match(html, /value="\+972551234123"/);
});

test('a layout field cannot make the page include a server file', async () => {
  const res = await post(app.baseUrl, '/account_details', { ...profile, layout: './../package.json' }, { cookie });
  const html = await res.text();
  assert.doesNotMatch(html, /"dependencies"/, 'package.json was disclosed');
  assert.doesNotMatch(html, /"name": "goof"/, 'package.json was disclosed');
});
