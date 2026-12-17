'use strict';

// Reflected XSS in GET /login: redirectPage is written into the page
// unescaped (README "Cross-site Scripting" example).

const { test, before } = require('node:test');
const assert = require('node:assert');
const { startApp } = require('./helpers/app');

let app;
before(async () => {
  app = await startApp();
});

const login = async (redirectPage) => {
  const res = await fetch(`${app.baseUrl}/login?redirectPage=${encodeURIComponent(redirectPage)}`);
  assert.strictEqual(res.status, 200);
  return res.text();
};

test('redirectPage cannot break out of the attribute and inject a script', async () => {
  const html = await login('"><script>alert(1)</script>');
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  assert.match(html, /value="&#34;&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;"/);
});

test('redirectPage cannot add an event handler attribute', async () => {
  const html = await login('" autofocus onfocus="alert(1)');
  assert.doesNotMatch(html, /" autofocus onfocus="alert\(1\)/);
});

test('a plain redirectPage is still passed through to the form', async () => {
  const html = await login('/account_details');
  assert.match(html, /name="redirectPage" value="\/account_details"/);
});
