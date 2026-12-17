'use strict';

// Regression tests for the mongoose / mongodb advisories fixed by upgrading
// mongoose 4.2.4 -> 9.x and mongodb 3.5.9 -> 7.9.x. Each test replays the
// advisory's payload against the installed library. Tests that need a real
// server run when MONGODB_URI is set (CI starts a MongoDB service for them).

const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const mongoose = require('mongoose');

const MONGODB_URI = process.env.MONGODB_URI;
const needsDb = { skip: MONGODB_URI ? false : 'MONGODB_URI not set' };

// Checks for pollution, then always undoes it so one vulnerable path cannot
// break the tests that run after it.
function assertNotPolluted() {
  const problems = [];
  for (const key of ['polluted', '$fullPath', '$parentSchemaDocArray']) {
    if (Object.prototype.hasOwnProperty(key)) problems.push(`Object.prototype.${key}`);
    delete Object.prototype[key];
  }
  if (Object.prototype.hasOwnProperty.call(Function.prototype, 'polluted')) problems.push('Function.prototype.polluted');
  delete Function.prototype.polluted;
  if (Object.prototype.hasOwnProperty.call(Object.prototype.toString, 'call')) problems.push('Object.prototype.toString.call');
  delete Object.prototype.toString.call;
  assert.deepStrictEqual(problems, [], `prototype pollution: ${problems.join(', ')}`);
}

function versionAtLeast(actual, min) {
  const a = actual.split('.').map(Number);
  const b = min.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return true;
}

function installedVersion(pkg, fromDir) {
  const pkgJson = require.resolve(`${pkg}/package.json`, { paths: [fromDir] });
  return require(pkgJson).version;
}

let n = 0;
function freshModel(schema) {
  return mongoose.model(`SecTest${++n}`, schema);
}

test.describe('mongoose without a server', () => {
  test.afterEach(assertNotPolluted);

  test('Schema() ignores a __proto__ definition (SNYK-JS-MONGOOSE-1086688)', () => {
    try { mongoose.Schema(JSON.parse('{"__proto__":{"polluted":"HACKED"}}')); } catch (e) { /* rejecting is fine */ }
  });

  test('Schema.path() rejects __proto__ paths (CVE-2022-2564)', () => {
    const schema = new mongoose.Schema();
    try { schema.path('__proto__.toString', [String]); } catch (e) { /* rejecting is fine */ }
    assert.strictEqual(typeof ({}).toString(), 'string');
  });

  test('Schema.virtual() rejects __proto__/constructor/prototype segments (CVE-2026-125118)', () => {
    for (const p of ['__proto__.polluted', 'constructor.prototype.polluted', 'prototype.polluted']) {
      const schema = new mongoose.Schema({ name: String });
      try { schema.virtual(p).get(() => 'HACKED'); } catch (e) { /* rejecting is fine */ }
    }
  });

  test('new Model() and doc.set() cannot overwrite toString.call (CVE-2026-125117)', () => {
    const Model = freshModel(new mongoose.Schema({ name: String }, { strict: false }));
    try { new Model({ 'toString.call': 'HACKED', name: 'x' }); } catch (e) { /* rejecting is fine */ }
    const doc = new Model({ name: 'x' });
    try { doc.set('toString.call', 'HACKED'); } catch (e) { /* rejecting is fine */ }
    try { doc.set('__proto__.polluted', 'HACKED'); } catch (e) { /* rejecting is fine */ }
  });

  test('update casting ignores __proto__-prefixed paths (SNYK-JS-MONGOOSE-18319533)', () => {
    const Model = freshModel(new mongoose.Schema({ name: String, arr: [{ x: String }] }));
    const q = Model.updateOne({}, { '__proto__.$fullPath': 'HACKED', '__proto__.arr.0.x': 'HACKED' });
    try { q._castUpdate(q.getUpdate()); } catch (e) { /* rejecting is fine */ }
  });

  test('a user-supplied discriminator key "constructor" does not resolve to a builtin (CVE-2026-125116)', () => {
    const Base = freshModel(new mongoose.Schema({ name: String }));
    Base.discriminator(`SecTestChild${n}`, new mongoose.Schema({ extra: String }));
    for (const key of ['constructor', 'toString', 'hasOwnProperty']) {
      const doc = Base.hydrate({ _id: new mongoose.Types.ObjectId(), __t: key, name: 'x' });
      assert.ok(doc instanceof Base, `__t=${key} hydrated to something other than a ${Base.modelName}`);
    }
  });

  test('a number assigned to a Buffer path does not allocate uninitialized memory (npm:mongoose:20160116)', () => {
    // Todo.content in mongoose-db.js is a Buffer path fed from request bodies.
    const Todo = freshModel(new mongoose.Schema({ content: Buffer }));
    const todo = new Todo({ content: 100 });
    assert.notStrictEqual(todo.content && todo.content.length, 100);
  });
});

test.describe('installed versions', () => {
  const root = path.join(__dirname, '..', '..');
  const mongooseDir = path.dirname(require.resolve('mongoose/package.json'));
  const mongodbDir = path.dirname(require.resolve('mongodb/package.json', { paths: [mongooseDir] }));

  test('mongoose is at or above every fixed-in version on the 9.x line', () => {
    assert.ok(versionAtLeast(installedVersion('mongoose', root), '9.12.2'));
  });

  test('mongodb (direct and via mongoose) is >= 7.9.1 (CVE-2026-126837, CVE-2026-129929)', () => {
    assert.ok(versionAtLeast(installedVersion('mongodb', root), '7.9.1'));
    assert.ok(versionAtLeast(installedVersion('mongodb', mongooseDir), '7.9.1'));
  });

  test('mquery and mpath are fixed; the driver no longer depends on bl, kerberos or mongodb-core', () => {
    assert.ok(versionAtLeast(installedVersion('mquery', mongooseDir), '3.2.5'));
    assert.ok(versionAtLeast(installedVersion('mpath', mongooseDir), '0.8.4'));
    for (const dir of [mongodbDir, mongooseDir]) {
      const deps = require(path.join(dir, 'package.json')).dependencies || {};
      for (const pkg of ['bl', 'kerberos', 'mongodb-core']) {
        assert.strictEqual(deps[pkg], undefined, `${path.basename(dir)} still depends on ${pkg}`);
      }
    }
  });
});

test.describe('mongoose against MongoDB', needsDb, () => {
  let conn;
  let User;
  let Post;

  test.before(async () => {
    conn = await mongoose.createConnection(MONGODB_URI, { dbName: `goof_security_${process.pid}` }).asPromise();
    User = conn.model('User', new mongoose.Schema({
      username: String,
      password: { type: String, select: false },
      secret: String,
    }));
    Post = conn.model('Post', new mongoose.Schema({ title: String, author: { type: mongoose.Schema.Types.ObjectId, ref: 'User' } }));
    const admin = await User.create({ username: 'admin', password: 'hunter2', secret: 'top' });
    await Post.create({ title: 'hello', author: admin._id });
  });

  test.after(async () => {
    if (conn) {
      await conn.dropDatabase();
      await conn.close();
    }
  });

  test.afterEach(assertNotPolluted);

  test('countDocuments() applies sanitizeFilter (CVE-2026-125120)', async () => {
    let count = 0;
    try {
      count = await User.countDocuments({ username: 'admin', password: { $ne: 'wrong' } })
        .setOptions({ sanitizeFilter: true });
    } catch (e) {
      // sanitizeFilter wraps the object in $eq, which fails to cast to a string: a safe outcome.
      assert.strictEqual(e.name, 'CastError');
    }
    assert.strictEqual(count, 0);
    // Control: without sanitizeFilter the selector is honoured, so the assertion above is meaningful.
    assert.strictEqual(await User.countDocuments({ username: 'admin', password: { $ne: 'wrong' } }), 1);
  });

  test('sanitizeFilter blocks $nor and internal $_internalSchema* operators (CVE-2026-42334, CVE-2026-142595)', async () => {
    const payloads = [
      { $nor: [{ password: { $ne: 'wrong' } }] },
      { $_internalSchemaXor: [{ password: { $ne: 'wrong' } }, { username: 'nobody' }] },
      { $_internalSchemaCond: [{ username: 'admin' }, { password: { $regex: '^h' } }, { username: 'nobody' }] },
    ];
    for (const filter of payloads) {
      let found = [];
      try {
        found = await User.find(filter).setOptions({ sanitizeFilter: true });
      } catch (e) { /* rejecting the filter is a safe outcome */ }
      assert.strictEqual(found.length, 0, `filter ${JSON.stringify(filter)} matched admin`);
    }
  });

  test('populate() rejects $where in match (CVE-2024-53900, CVE-2025-23061)', async () => {
    for (const match of [{ $where: 'true' }, { $or: [{ $where: 'true' }] }]) {
      await assert.rejects(Post.find().populate({ path: 'author', match }));
    }
  });

  test('$rename into __proto__ does not pollute Object.prototype on read (CVE-2023-3696)', async () => {
    const Example = conn.model('Example', new mongoose.Schema({ hello: String }));
    const ex = await Example.create({ hello: 'world!' });
    try {
      await Example.findByIdAndUpdate(ex._id, { $rename: { hello: '__proto__.polluted' } });
    } catch (e) { /* rejecting the update is fine */ }
    await Example.find();
  });

  test('updateOne() with a __proto__ dotted path does not pollute (SNYK-JS-MONGOOSE-18319533)', async () => {
    try {
      await User.updateOne({ username: 'admin' }, { '__proto__.$fullPath': 'HACKED', '__proto__.polluted': 'HACKED' });
    } catch (e) { /* rejecting the update is fine */ }
  });

  test('sanitizeProjection does not leak select:false fields via expressions (CVE-2026-142597)', async () => {
    let docs = [];
    try {
      docs = await User.find({ username: 'admin' })
        .select({ username: { $concat: ['$password'] } })
        .setOptions({ sanitizeProjection: true })
        .lean();
    } catch (e) { /* rejecting the projection is fine */ }
    for (const d of docs) {
      assert.ok(!JSON.stringify(d).includes('hunter2'), 'password leaked through projection');
    }
    let elemDocs = [];
    try {
      elemDocs = await User.find({ username: 'admin' }).select({ secret: { $elemMatch: 'bad' } }).lean();
    } catch (e) { /* an invalid $elemMatch must throw, not drop the projection */ }
    for (const d of elemDocs) {
      assert.strictEqual(d.password, undefined, 'invalid $elemMatch dropped the projection');
    }
  });

  test('a filter carrying _bsontype is not ignored (CVE-2019-17426)', async () => {
    const found = await User.find({ username: 'nobody', _bsontype: 'ObjectId' }).catch(() => []);
    assert.strictEqual(found.length, 0);
  });
});
