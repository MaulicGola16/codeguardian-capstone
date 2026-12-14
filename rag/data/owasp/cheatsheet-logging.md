---
title: Logging Cheat Sheet (summary)
source: OWASP Cheat Sheet Series - Logging
url: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
doc_type: owasp
topic: logging
language: any
owasp_id: A09:2021
cwe_id: CWE-532,CWE-117,CWE-778
---

# Security Logging

## What to log

Record security-relevant events: successful and failed logins, access-control failures,
input-validation failures, changes to permissions and accounts, use of administrative
functions, and application errors. Each entry should say when (UTC timestamp), where
(service, endpoint), who (user or service id, source address) and what (event type,
outcome), plus a correlation id that ties together the entries for one request.

## What never to log

Never write passwords, session ids, access tokens, API keys, encryption keys, connection
strings, full payment card numbers or unnecessary personal data to logs (CWE-532). Mask
or hash them if a reference is needed. Remember that exception messages and request dumps
often contain these values.

## Prevent log injection

User input written to logs can forge entries by inserting newlines, or attack log viewers
with markup (CWE-117). Use structured logging (JSON) so values are encoded as fields,
or strip carriage-return and line-feed characters from input before logging.

## Error handling and exceptions

Catch exceptions at a boundary, log the detail server-side with the correlation id, and
return a generic message to the client. Do not swallow exceptions with a bare `except:`
or `except Exception: pass`; silent failures hide attacks and bugs.

## Protect and monitor logs

Send logs to a central, access-controlled store, protect them from tampering, define
retention, and set alerts for suspicious patterns such as many failed logins.
