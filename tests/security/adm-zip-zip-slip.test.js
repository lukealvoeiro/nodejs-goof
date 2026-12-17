'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const AdmZip = require('adm-zip');

function crc32(buf) {
  let crc = ~0;
  for (const byte of buf) {
    crc ^= byte;
    for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return ~crc >>> 0;
}

// Builds an uncompressed zip by hand so entry names are kept verbatim
// (zip tools normalise "../" away, which would hide the bug).
function buildZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name);
    const body = Buffer.from(data);
    const crc = crc32(body);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(body.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(body.length, 20);
    central.writeUInt32LE(body.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, nameBuf, body);
    centrals.push(central, nameBuf);
    offset += local.length + nameBuf.length + body.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

function tempDirs(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'zipslip-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const target = path.join(base, 'extract', 'here');
  fs.mkdirSync(target, { recursive: true });
  return { base, target };
}

// Same call pattern as the /import route in routes/index.js.
function extractLikeImportRoute(zipBuffer, dir) {
  const zip = AdmZip(zipBuffer);
  zip.extractAllTo(dir, true);
}

test('Zip Slip: "../" entries cannot be written outside the extraction directory', (t) => {
  const { base, target } = tempDirs(t);
  const zip = buildZip([
    { name: 'backup.txt', data: 'ok,,,\n' },
    { name: '../../evil.txt', data: 'pwned' },
  ]);
  try {
    extractLikeImportRoute(zip, target);
  } catch (e) {
    // Rejecting the archive is an acceptable outcome.
  }
  assert.strictEqual(fs.existsSync(path.join(base, 'evil.txt')), false, 'file escaped the extraction directory');
  assert.strictEqual(fs.existsSync(path.join(base, 'extract', 'evil.txt')), false);
});

test('Zip Slip: absolute-path entries cannot be written outside the extraction directory', (t) => {
  const { base, target } = tempDirs(t);
  const outside = path.join(base, 'abs-evil.txt');
  try {
    extractLikeImportRoute(buildZip([{ name: outside, data: 'pwned' }]), target);
  } catch (e) {
    // Rejecting the archive is an acceptable outcome.
  }
  assert.strictEqual(fs.existsSync(outside), false, 'absolute path entry escaped');
});

test('normal archives still extract', (t) => {
  const { target } = tempDirs(t);
  extractLikeImportRoute(buildZip([{ name: 'dir/backup.txt', data: 'buy milk,,,\n' }]), target);
  assert.strictEqual(fs.readFileSync(path.join(target, 'dir', 'backup.txt'), 'utf8'), 'buy milk,,,\n');
});

test('installed adm-zip is at or above 0.6.1', () => {
  const [maj, min, patch] = require('adm-zip/package.json').version.split('.').map(Number);
  assert.ok(maj > 0 || min > 6 || (min === 6 && patch >= 1), `adm-zip ${maj}.${min}.${patch} < 0.6.1`);
});
