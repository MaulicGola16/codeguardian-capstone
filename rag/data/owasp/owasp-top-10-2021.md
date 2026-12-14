---
title: OWASP Top 10 (2021)
source: OWASP Top 10 2021
url: https://owasp.org/Top10/
doc_type: owasp
topic: vulnerability-classes
language: any
---

# OWASP Top 10 (2021)

A summary, written for CodeGuardian AI, of the ten most critical web application risk
categories, with what each looks like in code and how to prevent it. Each section is one
retrieval chunk.

## A01:2021 Broken Access Control
<!-- meta: owasp_id=A01:2021; cwe_id=CWE-22,CWE-284,CWE-639,CWE-352 -->

Access control decides what an authenticated user is allowed to do. It is broken when a
user can act outside their intended permissions: reading another user's record by
changing an id in the URL (insecure direct object reference), calling an admin API without
the admin role, or reaching files outside an allowed folder through `../` path traversal.

Signs in code: handlers that load an object by id without checking that it belongs to the
caller; authorisation done only in the user interface; file paths built from request input
without normalising and checking them against a base directory; CORS that allows any origin
with credentials.

Prevention: deny by default; enforce authorisation on the server for every request; check
record ownership in the data query itself (`WHERE id = ? AND owner_id = ?`); resolve file
paths and confirm they stay inside the allowed root; log access-control failures and alert
on repeated attempts; rate-limit APIs.

## A02:2021 Cryptographic Failures
<!-- meta: owasp_id=A02:2021; cwe_id=CWE-327,CWE-328,CWE-916,CWE-319 -->

Formerly "Sensitive Data Exposure". The root cause is missing or weak cryptography:
sending data in clear text, using broken algorithms such as MD5, SHA-1, DES or RC4,
hard-coded or reused keys, predictable random numbers for tokens, or storing passwords with
a fast unsalted hash.

Signs in code: `hashlib.md5` or `hashlib.sha1` used for passwords or integrity of security
data; `random.random()` used for session tokens; `verify=False` on HTTPS requests; ECB mode;
keys written in source files.

Prevention: classify the data and encrypt sensitive data at rest and in transit (TLS 1.2+);
use strong, current algorithms (AES-GCM, SHA-256 or better); store passwords with an
adaptive, salted function (Argon2id, scrypt, bcrypt or PBKDF2); generate tokens with a
cryptographically secure generator (`secrets` in Python, `crypto.randomBytes` in Node.js);
keep keys in a key vault, not in code.

## A03:2021 Injection
<!-- meta: owasp_id=A03:2021; cwe_id=CWE-89,CWE-78,CWE-79,CWE-94,CWE-95 -->

Injection happens when untrusted data is sent to an interpreter as part of a command or
query, so the data changes the meaning of the command. It covers SQL, NoSQL, OS command,
LDAP and expression-language injection, and (since 2021) cross-site scripting.

Signs in code: SQL built with string concatenation, `%` formatting or f-strings; shell
commands built from user input with `shell=True`, `os.system` or `child_process.exec`;
`eval` or `exec` on input; HTML assembled from input without encoding.

Prevention: keep data separate from commands. Use parameterised queries or a safe ORM API;
pass process arguments as a list without a shell; avoid `eval`; validate input with an
allow-list; encode output for the context it is written to (HTML, attribute, JavaScript,
URL). Static analysis (SAST) and code review should flag every place where input reaches an
interpreter.

## A04:2021 Insecure Design
<!-- meta: owasp_id=A04:2021; cwe_id=CWE-209,CWE-256,CWE-501 -->

Insecure design is a missing or ineffective control that no amount of correct coding can
fix, because the design never included it: no rate limit on a password-reset flow, trust
boundaries that are not defined, business rules that can be bypassed by repeating a step.

Prevention: threat-model features before building them; use secure design patterns and
reference architectures; write abuse cases alongside user stories; limit resource
consumption per user; separate tenants and trust zones explicitly.

## A05:2021 Security Misconfiguration
<!-- meta: owasp_id=A05:2021; cwe_id=CWE-16,CWE-611,CWE-209 -->

Insecure default settings, verbose error pages that reveal stack traces, debug mode left on
in production, unnecessary features enabled, open cloud storage, missing security headers,
and XML parsers that resolve external entities (XXE).

Signs in code: `DEBUG = True` in production settings; Flask `app.run(debug=True)`; returning
exception text to the client; XML parsing with external entities enabled; permissive CORS.

Prevention: a repeatable hardening process; minimal platforms; turn off debug and default
accounts; send generic error messages to users and detailed ones only to logs; use
`defusedxml` in Python; review cloud permissions; set security headers.

## A06:2021 Vulnerable and Outdated Components
<!-- meta: owasp_id=A06:2021; cwe_id=CWE-1395,CWE-1104 -->

Applications inherit the vulnerabilities of the libraries, frameworks and runtimes they
depend on. Risk is high when versions are unknown, unsupported or not patched, and when
dependencies are not scanned.

Signs in code: pinned versions with published CVEs in `requirements.txt` or
`package.json` (for example old PyYAML, Django, lodash or log4j versions); unmaintained
packages; no lock file.

Prevention: keep an inventory (SBOM); scan dependencies continuously (pip-audit, npm audit,
OWASP Dependency-Check, Dependabot); remove unused dependencies; obtain packages from
official sources; upgrade promptly and track end-of-life components.

## A07:2021 Identification and Authentication Failures
<!-- meta: owasp_id=A07:2021; cwe_id=CWE-287,CWE-798,CWE-384,CWE-521 -->

Weaknesses in confirming identity and managing sessions: allowing credential stuffing or
brute force, weak or default passwords, plain-text or weakly hashed passwords, session ids
in URLs, sessions that do not expire, and hard-coded credentials.

Prevention: multi-factor authentication; no default credentials; check new passwords
against breached-password lists; limit and log failed logins; generate new random session
ids after login and invalidate them on logout and timeout; store credentials in a secret
store, never in code.

## A08:2021 Software and Data Integrity Failures
<!-- meta: owasp_id=A08:2021; cwe_id=CWE-502,CWE-494,CWE-829 -->

Code and infrastructure that trust data or updates without verifying integrity:
deserialising untrusted data with formats that can execute code (Python `pickle`, unsafe
YAML loading, Java native serialisation), auto-updates without signature checks, and CI/CD
pipelines that pull unverified components.

Prevention: never deserialise untrusted input with code-executing formats; prefer JSON with
schema validation; use `yaml.safe_load`; sign and verify packages and data; protect the
build pipeline and review changes to it.

## A09:2021 Security Logging and Monitoring Failures
<!-- meta: owasp_id=A09:2021; cwe_id=CWE-778,CWE-117,CWE-532 -->

Without logging and monitoring, breaches go undetected. Failures include not logging logins
and high-value transactions, logs that are only stored locally, no alerting, and, in the
other direction, logging secrets or personal data, or writing unescaped input into logs
(log injection).

Prevention: log authentication, access-control and input-validation failures with enough
context; use a structured format that log tools can parse; never log passwords, tokens or
keys; encode user data written to logs; centralise logs and alert on suspicious patterns.

## A10:2021 Server-Side Request Forgery (SSRF)
<!-- meta: owasp_id=A10:2021; cwe_id=CWE-918 -->

SSRF occurs when an application fetches a remote resource from a user-supplied URL without
validating it, letting an attacker make the server call internal services, cloud metadata
endpoints (169.254.169.254) or other hosts behind the firewall.

Signs in code: `requests.get(request.args["url"])`, `fetch(req.query.url)`, webhook or
image-import features that accept arbitrary URLs.

Prevention: allow-list destination hosts and schemes; resolve the host and reject private,
loopback and link-local addresses; disable redirects or re-validate after them; segment the
network so application servers cannot reach sensitive internal endpoints.
