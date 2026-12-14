---
title: Cross Site Scripting Prevention Cheat Sheet (summary)
source: OWASP Cheat Sheet Series - Cross Site Scripting Prevention
url: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
doc_type: owasp
topic: xss
language: any
owasp_id: A03:2021
cwe_id: CWE-79
---

# Cross-Site Scripting (XSS) Prevention

## What XSS is

XSS lets an attacker run script in another user's browser by getting untrusted data into
a page without proper encoding. Reflected XSS echoes request input straight back;
stored XSS saves it (for example in a comment) and shows it to other users; DOM-based XSS
happens entirely in client-side JavaScript that writes input into the page. The script
can steal session tokens, act as the user or change the page.

## Output encoding by context

Encode data for the exact place it is written. HTML body text needs HTML entity encoding;
attribute values need attribute encoding and quoting; data placed in JavaScript needs
JavaScript encoding (or better, put it in a data attribute or JSON and read it); data in
URLs needs URL encoding and a scheme check that rejects `javascript:`.

## Use frameworks safely

Template engines such as Jinja2 (with autoescape on), Django templates, React and Angular
encode by default. XSS returns when the escape hatches are used with untrusted data:
`Markup()`, `|safe`, `mark_safe`, `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`.
Flask's `render_template_string` with user input is also dangerous (template injection).

## Safe DOM APIs in JavaScript

Use `textContent`, `innerText`, `setAttribute` on safe attributes and
`document.createElement` instead of `innerHTML`, `outerHTML`, `document.write` or
`insertAdjacentHTML`. If HTML from users must be shown, sanitise it with a maintained
library such as DOMPurify.

## Defence in depth

Set a Content Security Policy that blocks inline script, mark session cookies `HttpOnly`
and `Secure`, and validate input formats on the server.
