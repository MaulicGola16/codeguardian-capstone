---
title: JavaScript and Node.js secure coding guide
source: CodeGuardian JavaScript secure coding guide (based on OWASP Node.js and DOM cheat sheets)
url: https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html
doc_type: language
topic: secure-coding
language: javascript
---

# JavaScript and Node.js Secure Coding Guide

## Database queries in Node.js
<!-- meta: cwe_id=CWE-89,CWE-943; owasp_id=A03:2021 -->

Use placeholders with the driver: `db.query("SELECT * FROM users WHERE id = $1", [id])`
for pg, `?` for mysql2. Never build SQL with template literals containing request values.
For MongoDB, reject objects where strings are expected (to stop operator injection such
as `{"$ne": null}`) and avoid `$where` with input.

## Child processes
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021 -->

`child_process.exec` runs a shell; with input it allows command injection. Use
`execFile` or `spawn` with an arguments array and `shell: false`, validate arguments with
an allow-list, and prefer native Node.js APIs (`fs`, `dns`) over external programs.

## DOM and XSS in the browser
<!-- meta: cwe_id=CWE-79; owasp_id=A03:2021 -->

Write untrusted text with `textContent` or `innerText`, never with `innerHTML`,
`outerHTML`, `insertAdjacentHTML` or `document.write`. In React avoid
`dangerouslySetInnerHTML`; in Vue avoid `v-html`. Sanitise required HTML with DOMPurify.
Reject `javascript:` URLs before assigning them to `href` or `src`.

## Dynamic code
<!-- meta: cwe_id=CWE-95,CWE-94; owasp_id=A03:2021 -->

Do not pass input to `eval`, `new Function`, `setTimeout` or `setInterval` with string
arguments, or `vm.runInNewContext` (the `vm` module is not a security sandbox). Parse data
with `JSON.parse` and validate it with a schema library such as zod or ajv.

## Secrets, crypto and randomness
<!-- meta: cwe_id=CWE-798,CWE-328,CWE-330; owasp_id=A02:2021 -->

Read secrets from `process.env` or a vault, never from committed files. Use
`crypto.randomBytes` or `crypto.randomUUID` for tokens, not `Math.random`. Hash passwords
with argon2 or bcrypt; do not use `createHash("md5")` or `"sha1"` for security.

## Prototype pollution and object handling
<!-- meta: cwe_id=CWE-1321 -->

Merging untrusted JSON into objects with recursive merge helpers can set `__proto__` and
change the behaviour of every object. Use `Object.create(null)` or `Map` for
user-keyed data, reject `__proto__`, `constructor` and `prototype` keys, and keep merge
libraries updated.

## Express and API hardening
<!-- meta: cwe_id=CWE-209,CWE-352,CWE-1395; owasp_id=A05:2021 -->

Use helmet for security headers, limit request body size, add rate limiting, configure
CORS with an explicit origin list, use CSRF protection for cookie-based sessions, hide
stack traces in production error handlers, and run `npm audit` with a lock file in CI.
