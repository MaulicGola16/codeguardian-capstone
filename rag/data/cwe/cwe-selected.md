---
title: Selected CWE weakness entries
source: MITRE CWE
url: https://cwe.mitre.org/
doc_type: cwe
topic: weakness
language: any
---

# Selected CWE Entries

Short descriptions, written for CodeGuardian AI, of the weaknesses the scanner reports
most often. One section per weakness; each is one retrieval chunk. Severity hints map to
the CodeGuardian finding schema (critical, major, minor, info).

## CWE-89: SQL Injection
<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021; severity_hint=critical; url=https://cwe.mitre.org/data/definitions/89.html -->

Improper neutralisation of special elements used in an SQL command. The product builds all
or part of an SQL query from externally influenced input without neutralising elements that
change the query's meaning. Example: `cursor.execute("SELECT * FROM users WHERE name = '" +
name + "'")` or an f-string query. Consequences: reading or modifying any data, bypassing
authentication, sometimes command execution. Mitigation: parameterised queries or safe ORM
APIs for every value, allow-lists for identifiers, least-privilege database accounts.

## CWE-78: OS Command Injection
<!-- meta: cwe_id=CWE-78; owasp_id=A03:2021; severity_hint=critical; url=https://cwe.mitre.org/data/definitions/78.html -->

Improper neutralisation of special elements used in an OS command. Input reaches a shell
command, so metacharacters (`;`, `|`, `&&`, backticks) run extra commands. Examples:
`os.system("ping " + host)`, `subprocess.run(cmd, shell=True)` with input,
`child_process.exec("ls " + dir)`. Mitigation: avoid the shell; pass an argument list to
`subprocess.run` or `execFile`; validate arguments with an allow-list; run with least
privilege.

## CWE-79: Cross-site Scripting
<!-- meta: cwe_id=CWE-79; owasp_id=A03:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/79.html -->

Improper neutralisation of input during web page generation. User-controlled data is
placed into HTML or script without context-aware encoding, so it runs as script in the
victim's browser. Examples: `innerHTML = userInput`, `return "<h1>" + name + "</h1>"` in a
Flask view, `|safe` on input. Mitigation: auto-escaping templates, context-specific output
encoding, safe DOM APIs, HTML sanitisation for rich text, Content Security Policy.

## CWE-22: Path Traversal
<!-- meta: cwe_id=CWE-22; owasp_id=A01:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/22.html -->

Improper limitation of a pathname to a restricted directory. A file path built from input
can contain `../` sequences or an absolute path and reach files outside the intended
folder, for example `open(os.path.join(UPLOADS, request.args["name"]))`. Mitigation:
resolve the path (`Path(base, name).resolve()`), confirm it is inside the base directory
(`is_relative_to`), or map ids to files instead of accepting names; reject absolute paths.

## CWE-798: Use of Hard-coded Credentials
<!-- meta: cwe_id=CWE-798; owasp_id=A07:2021; severity_hint=critical; url=https://cwe.mitre.org/data/definitions/798.html -->

The product contains hard-coded credentials such as a password, API key or cryptographic
key, for example `DB_PASSWORD = "Sup3rS3cret!"` or `API_SECRET = "sk_live_..."` in a
settings module. Anyone with access to the code, its history or the built artefact gets the
secret, and it cannot be rotated without a release. Mitigation: load secrets from a vault
or environment variables at runtime, use managed identities, scan commits for secrets, and
rotate any secret that was committed.

## CWE-502: Deserialization of Untrusted Data
<!-- meta: cwe_id=CWE-502; owasp_id=A08:2021; severity_hint=critical; url=https://cwe.mitre.org/data/definitions/502.html -->

The product deserialises untrusted data without verifying that the result is valid and
safe. In Python, `pickle.loads(cookie_bytes)` or `yaml.load(text, Loader=yaml.Loader)` on
attacker-controlled data allows remote code execution. Mitigation: use JSON plus schema
validation, `yaml.safe_load`, signed data, and never unpickle data that crossed a trust
boundary.

## CWE-327: Use of a Broken or Risky Cryptographic Algorithm
<!-- meta: cwe_id=CWE-327; owasp_id=A02:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/327.html -->

The product uses a cryptographic algorithm that is known to be weak: DES, 3DES, RC4,
MD5 or SHA-1 for signatures, ECB mode, or home-made encryption. Mitigation: use vetted
libraries and current algorithms (AES-256-GCM, ChaCha20-Poly1305, SHA-256 or better,
RSA-2048+/ECDSA P-256+), and plan for algorithm agility.

## CWE-328: Use of Weak Hash
<!-- meta: cwe_id=CWE-328; owasp_id=A02:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/328.html -->

The product uses a hash algorithm that does not provide the security the context needs,
such as MD5 or SHA-1 for passwords, tokens or integrity checks, for example
`hashlib.md5(password.encode()).hexdigest()`. Attackers can find collisions or brute-force
the input. Mitigation: SHA-256 or SHA-3 for integrity; Argon2id, scrypt, bcrypt or PBKDF2
for passwords; mark non-security uses with `usedforsecurity=False`.

## CWE-916: Password Hash With Insufficient Computational Effort
<!-- meta: cwe_id=CWE-916; owasp_id=A02:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/916.html -->

Passwords are hashed with a scheme that is cheap to compute (a single fast hash, few
iterations, no salt), so stolen hashes are cracked quickly. Mitigation: adaptive salted
functions (Argon2id, scrypt, bcrypt, PBKDF2 with high iteration counts) and rehashing on
login when parameters improve.

## CWE-1395: Dependency on Vulnerable Third-Party Component
<!-- meta: cwe_id=CWE-1395; owasp_id=A06:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/1395.html -->

The product depends on a third-party library or framework version with known
vulnerabilities, for example `PyYAML==5.3.1` (CVE-2020-14343, arbitrary code execution via
`full_load`) pinned in `requirements.txt`. Mitigation: dependency scanning in CI
(pip-audit, npm audit), upgrade to fixed versions, maintain an SBOM, remove unused packages.

## CWE-95: Eval Injection
<!-- meta: cwe_id=CWE-95; owasp_id=A03:2021; severity_hint=critical; url=https://cwe.mitre.org/data/definitions/95.html -->

Input is passed to a dynamic code evaluator such as Python `eval`/`exec` or JavaScript
`eval`/`new Function`, letting an attacker run arbitrary code. Mitigation: do not evaluate
input; use `ast.literal_eval` for Python literals, `json.loads` for data, or a small
dedicated parser for expressions.

## CWE-918: Server-Side Request Forgery
<!-- meta: cwe_id=CWE-918; owasp_id=A10:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/918.html -->

The server fetches a URL supplied by the user without checking where it points, so it can
be made to call internal services or cloud metadata endpoints. Mitigation: allow-list hosts
and schemes, block private and link-local address ranges after DNS resolution, disable
redirects, and segment the network.

## CWE-611: XML External Entity Reference
<!-- meta: cwe_id=CWE-611; owasp_id=A05:2021; severity_hint=major; url=https://cwe.mitre.org/data/definitions/611.html -->

An XML parser resolves external entities defined in untrusted documents, which can read
local files, perform SSRF or exhaust resources. Mitigation: disable DTDs and external
entities; in Python use `defusedxml` instead of `xml.etree`, `lxml` defaults or `minidom`
for untrusted XML.

## CWE-209: Error Message Containing Sensitive Information
<!-- meta: cwe_id=CWE-209; owasp_id=A04:2021; severity_hint=minor; url=https://cwe.mitre.org/data/definitions/209.html -->

Error messages returned to users reveal stack traces, SQL, file paths, versions or
configuration, helping attackers. Example: `return str(exc), 500` or debug mode in
production. Mitigation: generic messages for clients, detailed logs server-side with a
correlation id, debug off in production.

## CWE-532: Insertion of Sensitive Information into Log File
<!-- meta: cwe_id=CWE-532; owasp_id=A09:2021; severity_hint=minor; url=https://cwe.mitre.org/data/definitions/532.html -->

Passwords, tokens, keys or personal data are written to logs, where many more people and
systems can read them. Example: `logger.info("login %s %s", user, password)`. Mitigation:
never log secrets, mask sensitive fields, review exception logging.

## CWE-772: Missing Release of Resource after Effective Lifetime
<!-- meta: cwe_id=CWE-772,CWE-404,CWE-775; severity_hint=minor; url=https://cwe.mitre.org/data/definitions/772.html -->

A resource such as a file handle, socket or database connection is opened but not closed
on every path, including error paths. Example: `f = open(path)` with no `close()`, or a
`sqlite3.connect()` whose connection is never closed when a query raises. Over time this
exhausts handles or connections. Mitigation: use context managers (`with open(...)`,
`with closing(conn)`), `try/finally`, or connection pools that return connections.

## CWE-476: NULL Pointer Dereference
<!-- meta: cwe_id=CWE-476; severity_hint=major; url=https://cwe.mitre.org/data/definitions/476.html -->

The code uses a value that may be null (`None` in Python, `null`/`undefined` in JavaScript)
without checking it. In Python a common case is `row = cursor.fetchone()` followed by
`row[0]` when no row matched, or `re.match(...).group(1)` when the pattern did not match;
both raise at runtime. Mitigation: check for `None` before use and handle the not-found
case explicitly.

## CWE-193: Off-by-one Error
<!-- meta: cwe_id=CWE-193; severity_hint=major; url=https://cwe.mitre.org/data/definitions/193.html -->

A loop bound or index is one too large or too small. In Python a typical example is
`for i in range(len(items) + 1): items[i]`, which raises `IndexError`, or `range(1,
len(items))`, which silently skips the first element. Mitigation: iterate directly over
items (`for item in items`), use `enumerate`, and test boundary cases.

## CWE-1188: Mutable Default Argument (insecure default initialisation)
<!-- meta: cwe_id=CWE-1188; severity_hint=minor; language=python; url=https://cwe.mitre.org/data/definitions/1188.html -->

In Python a default argument value is created once, when the function is defined. A
mutable default such as `def add(item, cart=[])` is shared between calls, so data leaks
from one call (or one user) to the next. Mitigation: use `None` as the default and create
a new list or dict inside the function.

## CWE-396 and CWE-703: Overly Broad Exception Handling
<!-- meta: cwe_id=CWE-396,CWE-703; severity_hint=minor; url=https://cwe.mitre.org/data/definitions/396.html -->

Catching every exception (`except:` or `except Exception: pass`) hides real errors,
including security failures, and leaves the program in an unknown state. Mitigation: catch
specific exceptions, log them, and re-raise or fail safely.
