'use strict';

// Shared request helpers for the security tests.

async function post(baseUrl, path, body, { cookie, method = 'POST', form = false } = {}) {
  const headers = {};
  if (cookie) headers.cookie = cookie;
  let payload;
  if (form) {
    headers['content-type'] = 'application/x-www-form-urlencoded';
    payload = new URLSearchParams(body).toString();
  } else {
    headers['content-type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  return fetch(baseUrl + path, { method, headers, body: payload, redirect: 'manual' });
}

function sessionCookie(res) {
  const raw = res.headers.get('set-cookie') || '';
  const m = raw.match(/connect\.sid=[^;]+/);
  return m ? m[0] : undefined;
}

module.exports = { post, sessionCookie };
