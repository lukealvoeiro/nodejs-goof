'use strict';

// Boots the real app.js for security tests without MongoDB or MySQL.
// Mongoose models are replaced with an in-memory store that applies the
// MongoDB query operators the exploits rely on ($gt, $ne, $regex, ...), so a
// query-injection payload behaves as it would against a real server.

const path = require('node:path');
const http = require('node:http');
const Module = require('node:module');

const root = path.join(__dirname, '..', '..', '..');
const mongoose = require(require.resolve('mongoose', { paths: [root] }));

let seq = 0;

function compare(a, b) {
  if (a === undefined || a === null || b === undefined || b === null) return NaN;
  if (typeof a !== typeof b) return NaN;
  return a < b ? -1 : a > b ? 1 : 0;
}

function matchOperators(value, ops) {
  return Object.keys(ops).every((op) => {
    const arg = ops[op];
    switch (op) {
      case '$eq': return value === arg;
      case '$ne': return value !== arg;
      case '$gt': return compare(value, arg) > 0;
      case '$gte': return compare(value, arg) >= 0;
      case '$lt': return compare(value, arg) < 0;
      case '$lte': return compare(value, arg) <= 0;
      case '$in': return Array.isArray(arg) && arg.includes(value);
      case '$nin': return Array.isArray(arg) && !arg.includes(value);
      case '$exists': return (value !== undefined) === Boolean(arg);
      case '$regex': return typeof value === 'string' && new RegExp(arg, ops.$options || '').test(value);
      case '$options': return true;
      default: throw new Error(`unsupported operator ${op}`);
    }
  });
}

function isOperatorObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v) &&
    Object.keys(v).length > 0 && Object.keys(v).every((k) => k.startsWith('$'));
}

function matches(doc, filter) {
  return Object.keys(filter || {}).every((key) => {
    const cond = filter[key];
    if (key === '$or') return cond.some((f) => matches(doc, f));
    if (key === '$and') return cond.every((f) => matches(doc, f));
    if (key.startsWith('$')) throw new Error(`unsupported operator ${key}`);
    if (isOperatorObject(cond)) return matchOperators(doc[key], cond);
    if (cond !== null && typeof cond === 'object') return JSON.stringify(doc[key]) === JSON.stringify(cond);
    return doc[key] === cond;
  });
}

// Supports both the callback style (mongoose 4) and the promise style
// (mongoose 6+) that the routes may use.
function query(run, cb) {
  const exec = () => Promise.resolve().then(run);
  if (typeof cb === 'function') {
    setImmediate(() => {
      let result;
      try { result = run(); } catch (err) { return cb(err); }
      cb(null, result);
    });
    return undefined;
  }
  const q = {
    sort() { return q; },
    exec(done) {
      if (typeof done === 'function') return query(run, done);
      return exec();
    },
    then(onOk, onErr) { return exec().then(onOk, onErr); },
    catch(onErr) { return exec().catch(onErr); },
  };
  return q;
}

function createModel(name) {
  const store = [];
  function Model(doc) {
    Object.assign(this, doc);
    if (this._id === undefined) this._id = String(++seq);
  }
  Model.modelName = name;
  Model.store = store;
  Model.find = (filter, cb) => query(() => store.filter((d) => matches(d, filter)), cb);
  Model.findOne = (filter, cb) => query(() => store.find((d) => matches(d, filter)) || null, cb);
  Model.findById = (id, cb) => query(() => store.find((d) => String(d._id) === String(id)) || null, cb);
  Model.create = (doc) => new Model(doc).save();
  Model.prototype.save = function (cb) {
    if (!store.includes(this)) store.push(this);
    return query(() => this, cb);
  };
  Model.prototype.remove = Model.prototype.deleteOne = function (cb) {
    const i = store.indexOf(this);
    if (i >= 0) store.splice(i, 1);
    return query(() => this, cb);
  };
  return Model;
}

function stubModule(file, exports) {
  const m = new Module(file);
  m.filename = file;
  m.loaded = true;
  m.exports = exports;
  require.cache[file] = m;
}

let started;

// Starts app.js once per test process on a random port.
// Returns { baseUrl, models: { User, Todo }, server }.
function startApp() {
  if (started) return started;

  const models = {};
  mongoose.connect = () => Promise.resolve(mongoose);
  mongoose.model = (modelName) => {
    if (!models[modelName]) models[modelName] = createModel(modelName);
    return models[modelName];
  };
  stubModule(path.join(root, 'typeorm-db.js'), {});

  let server;
  const realCreateServer = http.createServer;
  http.createServer = function (...args) {
    // The old etag module hashes with an algorithm OpenSSL 3 only provides
    // under --openssl-legacy-provider (set by `npm start`, not by node --test).
    if (args[0] && typeof args[0].set === 'function') args[0].set('etag', false);
    server = realCreateServer.apply(this, args);
    return server;
  };
  process.env.PORT = '0';
  const quiet = process.env.SECURITY_TEST_VERBOSE ? null : console.log;
  if (quiet) console.log = () => {};
  try {
    require(path.join(root, 'app.js'));
  } finally {
    http.createServer = realCreateServer;
  }

  started = new Promise((resolve, reject) => {
    const ready = () => {
      server.unref();
      if (quiet) console.log = quiet;
      resolve({ baseUrl: `http://127.0.0.1:${server.address().port}`, models, server });
    };
    if (server.listening) ready();
    else {
      server.once('listening', ready);
      server.once('error', reject);
    }
  });
  return started;
}

module.exports = { startApp, root };
