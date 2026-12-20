const express = require('express');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const { rateLimit } = require('express-rate-limit');
const session = require('express-session');
const fileUpload = require('express-fileupload');
const markdown = require('markdown-it')({ html: false });
const { connectMongo } = require('./mongoose-db');
const { connectMysql } = require('./mysql-db');
const routes = require('./routes');

function createApp(users, { sessionSecret = randomBytes(32).toString('hex'), secureCookies = false } = {}) {
  const app = express();
  app.disable('x-powered-by');
  if (secureCookies) app.set('trust proxy', 1);
  app.engine('ejs', require('ejs-mate'));
  app.set('views', path.join(__dirname, 'views'));
  app.set('view engine', 'ejs');
  app.locals.renderMarkdown = (content) => markdown.renderInline(content.toString());

  app.use(require('morgan')(':method :status :response-time ms'));
  app.use('/public', express.static(path.join(__dirname, 'public'), { redirect: false }));
  app.use((req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const origin = req.get('origin');
    if (req.get('sec-fetch-site') === 'cross-site' ||
        (origin && origin !== `${req.protocol}://${req.get('host')}`)) {
      return res.sendStatus(403);
    }
    next();
  });
  const writeLimit = rateLimit({ windowMs: 60_000, limit: 30, standardHeaders: 'draft-8', legacyHeaders: false });
  const loginLimit = rateLimit({ windowMs: 60_000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false });
  app.use(session({
    secret: sessionSecret,
    name: 'goof.sid',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, path: '/', maxAge: 8 * 60 * 60 * 1000, sameSite: 'strict', secure: secureCookies }
  }));
  app.use(express.json());
  app.use(express.urlencoded({ extended: false }));

  app.get('/', routes.index);
  app.get('/login', routes.login);
  app.post('/login', loginLimit, routes.loginHandler);
  app.get('/admin', routes.isLoggedIn, routes.admin);
  app.get('/account_details', routes.isLoggedIn, routes.getAccountDetails);
  app.post('/account_details', routes.isLoggedIn, routes.saveAccountDetails);
  app.post('/logout', routes.logout);
  app.post('/create', writeLimit, routes.create);
  app.post('/destroy/:id', routes.destroy);
  app.get('/edit/:id', routes.edit);
  app.post('/update/:id', routes.update);
  app.post('/import', writeLimit, fileUpload({
    limits: { fileSize: routes.importLimit, files: 1, parts: 4 },
    abortOnLimit: true
  }), routes.import);
  app.get('/about_new', routes.aboutNew);
  app.get('/chat', routes.chat.get);
  app.put('/chat', routes.chat.add);
  app.delete('/chat', routes.isLoggedIn, routes.chat.delete);
  app.use('/users', routes.isLoggedIn, require('./routes/users')(users));
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err.status >= 400 && err.status < 500) return res.sendStatus(err.status);
    if (err.name === 'CastError') return res.sendStatus(404);
    console.error('Request failed:', err.name);
    res.sendStatus(500);
  });
  return app;
}

async function main() {
  await connectMongo();
  const users = await connectMysql();
  const port = process.env.PORT || 3001;
  createApp(users, {
    sessionSecret: process.env.SESSION_SECRET,
    secureCookies: process.env.SECURE_COOKIES === '1'
  }).listen(port, () => console.log('Express server listening on port ' + port));
}

if (require.main === module) {
  main().catch((err) => {
    console.error('Startup failed:', err.name, err.code || '');
    process.exit(1);
  });
}

module.exports = createApp;
