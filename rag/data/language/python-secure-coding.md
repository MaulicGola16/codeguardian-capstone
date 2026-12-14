---
title: Python secure coding guide
source: CodeGuardian Python secure coding guide (based on OWASP, Python docs and Bandit rules)
url: https://docs.python.org/3/library/security_warnings.html
doc_type: language
topic: secure-coding
language: python
---

# Python Secure Coding Guide

## Database access in Python
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021 -->

Always pass values to `cursor.execute` as the second argument and never format them into
the SQL string. sqlite3 uses `?` placeholders, psycopg and MySQL drivers use `%s`:
`cursor.execute("SELECT id FROM orders WHERE user_id = %s", (user_id,))`. With SQLAlchemy
use the query API or `text()` with named bind parameters. Open connections with a context
manager or `contextlib.closing` so they are released when a query raises, and check
`fetchone()` results for `None` before indexing them.

## Running external commands
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021 -->

Use `subprocess.run([...], check=True, timeout=...)` with a list of arguments and the
default `shell=False`. Do not use `os.system`, `os.popen`, `subprocess` with `shell=True`,
or `commands`-style helpers with input. Resolve the executable with `shutil.which` if a
full path is needed, validate every argument, and put `--` before positional values.

## Serialisation and parsing
<!-- meta: cwe_id=CWE-502,CWE-611; owasp_id=A08:2021 -->

Use `json` for data exchange. Never call `pickle.load(s)`, `marshal.loads` or `shelve` on
data from users, files uploads, cookies or the network. Use `yaml.safe_load` instead of
`yaml.load`. Parse untrusted XML with `defusedxml`. Validate parsed data with pydantic or
a schema before using it.

## Cryptography, hashing and randomness
<!-- meta: cwe_id=CWE-328,CWE-327,CWE-330; owasp_id=A02:2021 -->

Use the `secrets` module (`secrets.token_urlsafe(32)`) for tokens, session ids and reset
codes; the `random` module is predictable. Do not use `hashlib.md5` or `hashlib.sha1` for
anything security-related; use SHA-256 for integrity and Argon2id, bcrypt, scrypt or
`hashlib.pbkdf2_hmac` for passwords. Use the `cryptography` package (Fernet or AESGCM) for
encryption, and compare secrets with `hmac.compare_digest`.

## Secrets and configuration
<!-- meta: cwe_id=CWE-798; owasp_id=A07:2021 -->

Never assign passwords, API keys or connection strings to variables in source files such
as `settings.py`. Read them from environment variables or a vault (for example with
`pydantic-settings` and Azure Key Vault references), keep `.env` out of git, and commit
only an example file. Turn `DEBUG` off in production.

## Dynamic code and templates
<!-- meta: cwe_id=CWE-95,CWE-94; owasp_id=A03:2021 -->

Avoid `eval`, `exec`, `compile` and `__import__` on input; `ast.literal_eval` safely parses
Python literals. Do not pass user input to `render_template_string` (Jinja2 template
injection) and keep Jinja2 autoescaping on.

## Files and paths
<!-- meta: cwe_id=CWE-22,CWE-377; owasp_id=A01:2021 -->

Build paths with `pathlib`, resolve them and check they stay inside an allowed base
directory. Use `tempfile.NamedTemporaryFile` or `mkstemp` instead of fixed names in
`/tmp`. Open files with `with open(...)` so handles are closed. Limit upload sizes.

## Language pitfalls that cause bugs
<!-- meta: cwe_id=CWE-1188,CWE-193,CWE-396 -->

Mutable default arguments (`def f(x, items=[])`) are shared between calls; use `None`.
`assert` statements are removed with `-O`, so never use them for security checks. Bare
`except:` hides errors. Comparing to `None` should use `is None`. Iterate over sequences
directly instead of index arithmetic to avoid off-by-one errors.

## Web frameworks (Flask, Django, FastAPI)
<!-- meta: cwe_id=CWE-352,CWE-79,CWE-209 -->

Keep CSRF protection on for form posts, use the framework's auto-escaping templates,
never run with `debug=True` in production, return generic error messages, set secure
cookie flags (`Secure`, `HttpOnly`, `SameSite`), and validate request bodies with schemas
(pydantic in FastAPI, forms or serializers in Django).
