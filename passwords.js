const { randomBytes, scrypt, timingSafeEqual } = require('node:crypto');
const { promisify } = require('node:util');
const deriveKey = promisify(scrypt);

function validPassword(value) {
  return typeof value === 'string' && value.length > 0 && Buffer.byteLength(value) <= 1024;
}

async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const key = await deriveKey(password, salt, 64);
  return `scrypt$${salt}$${key.toString('hex')}`;
}

async function verifyPassword(password, stored) {
  if (!validPassword(password) || typeof stored !== 'string') return false;
  const match = /^scrypt\$([a-f0-9]{32})\$([a-f0-9]{128})$/.exec(stored);
  if (!match) {
    // Disable the published demo credential and upgrade other legacy credentials on sign-in.
    if (stored.startsWith('scrypt$') || stored === 'SuperSecretPassword') return false;
    const candidate = Buffer.from(password);
    const legacy = Buffer.from(stored);
    return candidate.length === legacy.length && timingSafeEqual(candidate, legacy);
  }
  return timingSafeEqual(await deriveKey(password, match[1], 64), Buffer.from(match[2], 'hex'));
}

module.exports = { validPassword, hashPassword, verifyPassword };
