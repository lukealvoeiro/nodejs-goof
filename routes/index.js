const { Todo, User } = require('../mongoose-db');
const { hashPassword, verifyPassword, validPassword } = require('../passwords');
const { importLimit, readImport } = require('../import-file');
const validator = require('validator');
const moment = require('moment');
const ms = require('ms');

exports.importLimit = importLimit;

function localRedirect(value) {
  return typeof value === 'string' && /^\/(?!\/)[^\\\x00-\x20\x7f]*$/.test(value)
    ? value : '/admin';
}

exports.index = async (req, res, next) => {
  try {
    const todos = await Todo.find().sort('-updated_at');
    res.render('index', { title: 'Patch TODO List', todos });
  } catch (err) {
    next(err);
  }
};

exports.login = (req, res) => res.render('admin', {
  title: 'Admin Access', granted: false, redirectPage: localRedirect(req.query.redirectPage)
});

exports.loginHandler = async (req, res, next) => {
  const { username, password, redirectPage } = req.body || {};
  if (typeof username !== 'string' || !validator.isEmail(username) || !validPassword(password)) {
    return res.sendStatus(401);
  }
  try {
    const user = await User.findOne({ username });
    if (!user || !await verifyPassword(password, user.password)) return res.sendStatus(401);
    if (!user.password.startsWith('scrypt$')) {
      await User.updateOne({ _id: user._id, password: user.password },
        { $set: { password: await hashPassword(password) } });
    }
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.loggedIn = true;
      req.session.username = user.username;
      req.session.save((saveError) => {
        if (saveError) return next(saveError);
        res.redirect(localRedirect(redirectPage));
      });
    });
  } catch (err) {
    next(err);
  }
};

exports.admin = (req, res) => res.render('admin', { title: 'Admin Access Granted', granted: true });
exports.isLoggedIn = (req, res, next) => req.session.loggedIn ? next() : res.redirect('/');
exports.logout = (req, res, next) => {
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie('goof.sid');
    res.redirect('/');
  });
};

exports.getAccountDetails = (req, res) => res.render('account', { profile: {} });
exports.saveAccountDetails = (req, res) => {
  const { email, phone, firstname, lastname, country } = req.body || {};
  if (![email, phone, firstname, lastname, country].every((value) =>
    typeof value === 'string' && value.length <= 254) ||
    !validator.isEmail(email, { allow_display_name: true }) ||
    !validator.isMobilePhone(phone, 'he-IL') ||
    ![firstname, lastname, country].every((value) => validator.isAscii(value))) {
    return res.status(400).render('account', { profile: {} });
  }
  res.render('account', { profile: {
    email, phone, firstname: firstname.trimEnd(), lastname: lastname.trimEnd(), country
  } });
};

function reminder(content) {
  if (/!\[[^\]]*\]\(/.test(content)) return content;
  const index = content.indexOf(' in ');
  if (index < 1) return content;
  const period = ms(content.slice(index + 4).trim());
  return content.slice(0, index) + (period === undefined ? '' : ' [' + ms(period) + ']');
}

function validContent(content) {
  return typeof content === 'string' && content.trim().length > 0 && content.length <= 10000;
}

exports.create = async (req, res, next) => {
  const content = req.body?.content;
  if (!validContent(content)) return res.sendStatus(400);
  try {
    const todo = await Todo.create({ content: reminder(content), updated_at: Date.now() });
    res.location('/').status(302).send(todo.content.toString('base64'));
  } catch (err) {
    next(err);
  }
};

exports.destroy = async (req, res, next) => {
  try {
    if (!await Todo.findByIdAndDelete(req.params.id)) return res.sendStatus(404);
    res.redirect('/');
  } catch (err) {
    next(err);
  }
};

exports.edit = async (req, res, next) => {
  try {
    const todos = await Todo.find().sort('-updated_at');
    res.render('edit', { title: 'TODO', todos, current: req.params.id });
  } catch (err) {
    next(err);
  }
};

exports.update = async (req, res, next) => {
  const content = req.body?.content;
  if (!validContent(content)) return res.sendStatus(400);
  try {
    if (!await Todo.findByIdAndUpdate(req.params.id, { content, updated_at: Date.now() })) {
      return res.sendStatus(404);
    }
    res.redirect('/');
  } catch (err) {
    next(err);
  }
};

exports.import = async (req, res, next) => {
  const file = req.files?.importFile;
  if (!file || !Buffer.isBuffer(file.data) || file.truncated) return res.sendStatus(400);

  let data;
  try {
    data = await readImport(file.data);
  } catch {
    return res.status(400).send('Invalid import file');
  }

  const todos = [];
  for (const line of data.split(/\r?\n/)) {
    const [what, when, locale, format] = line.split(',');
    if (!what.trim()) continue;
    let content = what;
    if (when?.trim() && locale?.trim() && format?.trim()) {
      const date = moment(when, [moment.ISO_8601, moment.RFC_2822], true);
      if (date.isValid()) {
        const selectedLocale = moment.locales().includes(locale.toLowerCase()) ? locale : 'en';
        content += ' [' + date.locale(selectedLocale).format(format) + ']';
      }
    }
    if (!validContent(content) || todos.length >= 1000) return res.sendStatus(400);
    todos.push({ content, updated_at: Date.now() });
  }

  try {
    await Todo.insertMany(todos);
    res.redirect('/');
  } catch (err) {
    next(err);
  }
};

exports.aboutNew = (req, res) => res.render('about_new', {
  title: 'Patch TODO List',
  subhead: 'Vulnerabilities at their best',
  device: typeof req.query.device === 'string' ? req.query.device : ''
});

const messages = [];
let lastId = 1;

exports.chat = {
  get(req, res) {
    res.json(messages);
  },
  add(req, res) {
    if (!req.session.loggedIn) return res.sendStatus(403);
    const { text, icon = '👋' } = req.body?.message || {};
    if (!validContent(text) || typeof icon !== 'string' || icon.length > 32) return res.sendStatus(400);
    if (messages.length >= 1000) return res.sendStatus(429);
    messages.push({ text, icon, id: lastId++, timestamp: Date.now(), userName: req.session.username });
    res.json({ ok: true });
  },
  delete(req, res) {
    const index = messages.findIndex((message) => message.id === req.body?.messageId);
    if (index !== -1) messages.splice(index, 1);
    res.json({ ok: true });
  }
};
