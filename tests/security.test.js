const assert = require('node:assert/strict');
const { test } = require('node:test');
const { hashPassword, verifyPassword } = require('../passwords');
const { importLimit, readImport } = require('../import-file');

test('password hashes are salted and authenticate only the original password', async () => {
  const password = 'test passphrase';
  const stored = await hashPassword(password);
  assert.notEqual(stored, await hashPassword(password));
  assert.equal(await verifyPassword(password, stored), true);
  assert.equal(await verifyPassword('different passphrase', stored), false);
});

test('existing custom passwords can migrate and the published demo password is disabled', async () => {
  assert.equal(await verifyPassword('old custom password', 'old custom password'), true);
  assert.equal(await verifyPassword('SuperSecretPassword', 'SuperSecretPassword'), false);
  assert.equal(await verifyPassword({}, 'old custom password'), false);
});

test('imports preserve UTF-8 and reject oversized input', async () => {
  assert.equal(await readImport(Buffer.from('Café')), 'Café');
  await assert.rejects(readImport(Buffer.alloc(importLimit + 1)), /size limit/);
});
