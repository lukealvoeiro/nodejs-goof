'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const ejsMate = require('ejs-mate');
const markedModule = require('marked');
// marked >= 4 exports { marked }; older releases export the function itself.
const marked = markedModule.marked || markedModule;

const root = path.join(__dirname, '..', '..');

// Same options app.js sets before exposing marked to the views.
marked.setOptions({ sanitize: true, silent: true });

function renderIndex(content) {
  return new Promise((resolve, reject) => {
    ejsMate(path.join(root, 'views', 'index.ejs'), {
      settings: { views: path.join(root, 'views') },
      title: 'test',
      marked,
      todos: [{ _id: 'abc', content: Buffer.from(content) }],
    }, (err, html) => (err ? reject(err) : resolve(html)));
  });
}

function todoLink(html) {
  const match = html.match(/<a class="update-link"[^>]*>([\s\S]*?)<\/a>\s*<a class="del-btn"/);
  assert.ok(match, 'todo link not found in rendered page');
  return match[1];
}

test('markdown in a todo still renders', async () => {
  const html = todoLink(await renderIndex('**bold** and _em_'));
  assert.match(html, /<strong>bold<\/strong>/);
  assert.match(html, /<em>em<\/em>/);
});

const payloads = {
  'entity-encoded javascript: link (CVE-2016-10531)': "[Gotcha](javascript&#58this;alert('marked exploit successful'&#41;)",
  'plain javascript: link': '[click](javascript:alert(1))',
  'uppercase hex entity javascript: link': '[click](javascript&#X3a;alert(1))',
  'data: URI link (CVE-2017-1000427)': '[click](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)',
  'vbscript: link': '[click](vbscript:msgbox(1))',
  'raw script tag': '<script>alert(1)</script>',
  'raw img onerror': '<img src=x onerror=alert(1)>',
};

// Browsers decode character references in attributes (with or without the
// trailing semicolon) and ignore whitespace/control characters in the scheme.
function decodeHref(href) {
  return href
    .replace(/&#x([0-9a-f]+);?/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);?/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&colon;?/gi, ':')
    .replace(/[\u0000-\u0020]/g, '');
}

function linkTargets(html) {
  return [...html.matchAll(/\s(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)]
    .map((m) => decodeHref(m[1] ?? m[2] ?? m[3]));
}

for (const [name, payload] of Object.entries(payloads)) {
  test(`todo markdown is sanitized: ${name}`, async () => {
    const html = todoLink(await renderIndex(payload));
    for (const target of linkTargets(html)) {
      assert.doesNotMatch(target, /^(javascript|vbscript|data):/i, `unsafe link target: ${target}`);
    }
    assert.doesNotMatch(html, /<script|<img/i);
  });
}
