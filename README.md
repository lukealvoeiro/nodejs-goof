# Goof todo app

Goof is a Node.js todo app with Markdown, text and ZIP imports, and an admin area.
The repository retains historical security training fixtures under `exploits/`
and the historical SARIF report. The application image copies only runtime files.

## Run locally

Use Node.js 22.12 or later and MongoDB 8.0. Set `MONGODB_URI` if MongoDB is
outside the default local address, `mongodb://127.0.0.1/express-todo`.

Set a unique `ADMIN_PASSWORD` of at least 12 characters to bootstrap an admin
account. The default username is `admin@snyk.io` and can be changed with
`ADMIN_USERNAME`. Bootstrap preserves an existing custom password and replaces
the old published demo password for the configured account. Existing custom
plaintext passwords are upgraded to salted hashes on successful sign-in.

The optional users API uses MySQL 8.4. Configure `MYSQL_HOST`, `MYSQL_PORT`,
`MYSQL_USER`, `MYSQL_PASSWORD`, and `MYSQL_DATABASE`. Set `MYSQL_CA_FILE` to a
trusted CA PEM file for TLS. When serving through one trusted HTTPS proxy, set
`SECURE_COOKIES=1` and configure a stable random `SESSION_SECRET`. Sessions and
rate limits are kept in process memory.

```sh
npm ci
npm test
npm audit
npm start
```

Open the app on port 3001. Visit `/login` to sign in. The users API and chat writes
require an admin session. Todo deletion and logout use POST.

## Run with Docker Compose

Set `ADMIN_PASSWORD`, `MYSQL_PASSWORD`, and `SESSION_SECRET` via your shell or
an untracked Compose env file, then run `docker compose up --build`. Compose
binds the app to loopback and keeps both database ports on its internal network.
Move existing data from the former MongoDB 3 or MySQL 5 services using supported
database migration procedures before switching images. The app does not migrate
database server files.

## Import todos

Upload a UTF-8 text file or a ZIP containing a root-level `backup.txt`. Use one
todo per line. A line can include a date, locale, and display format as
`Task,2026-12-20,en,YYYY-MM-DD`. Imports allow up to 1 MiB of uploaded and
uncompressed data and up to 1,000 todos.
