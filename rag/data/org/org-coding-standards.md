---
title: Organisation coding standards (sample)
source: CodeGuardian sample organisation coding standards (replace with the trainer's sample)
url: internal://standards/coding-standards-v1
doc_type: org
topic: coding-standard
language: any
mandatory: false
---

# Organisation Coding Standards (sample)

Sample standards for CodeGuardian AI. Each rule is one retrieval chunk. Mandatory rules
must be followed; a violation of a mandatory security rule can block a pull request.
Recommended rules produce code-smell findings only.

## ORG-SEC-01: No secrets in source code
<!-- meta: rule_id=ORG-SEC-01; mandatory=true; cwe_id=CWE-798; topic=secrets -->

Mandatory. Passwords, API keys, tokens, connection strings and private keys must never be
written in source code, configuration files under version control, tests, or comments.
Load them from Azure Key Vault or environment variables, and use managed identities where
possible. A committed secret must be rotated within 24 hours, even if the commit is
reverted.

## ORG-SEC-02: Parameterised data access only
<!-- meta: rule_id=ORG-SEC-02; mandatory=true; cwe_id=CWE-89; topic=data-access -->

Mandatory. All database queries must use bound parameters or the ORM query API. Building
SQL, NoSQL or search queries with string concatenation, formatting or interpolation of any
variable is not allowed, even for values believed to be safe. Dynamic identifiers must come
from an allow-list in code.

## ORG-SEC-03: No shell execution with external input
<!-- meta: rule_id=ORG-SEC-03; mandatory=true; cwe_id=CWE-78; topic=process-execution -->

Mandatory. Code must not run a shell (`shell=True`, `os.system`, `exec`) with values that
come from users, files, the network or the environment. External programs are started with
an argument list, a timeout and validated arguments.

## ORG-SEC-04: Safe deserialisation
<!-- meta: rule_id=ORG-SEC-04; mandatory=true; cwe_id=CWE-502; topic=serialisation -->

Mandatory. Data from outside the process is deserialised only with data-only formats
(JSON, `yaml.safe_load`) and validated against a schema. `pickle`, `marshal` and unsafe YAML
loaders are forbidden for external data.

## ORG-SEC-05: Approved cryptography
<!-- meta: rule_id=ORG-SEC-05; mandatory=true; cwe_id=CWE-327,CWE-328; topic=cryptography -->

Mandatory. Use only approved algorithms: SHA-256 or better for hashing, Argon2id or bcrypt
for passwords, AES-GCM for encryption, the `secrets` module or `crypto.randomBytes` for
tokens. MD5, SHA-1, DES and ECB mode must not be used for any security purpose.

## ORG-DEP-01: Dependency policy
<!-- meta: rule_id=ORG-DEP-01; mandatory=true; cwe_id=CWE-1395; topic=dependencies -->

Mandatory. Every dependency is pinned in a requirements or lock file, comes from the
official registry, and passes the dependency audit in CI. Versions with known critical or
high vulnerabilities must be upgraded before merge. New dependencies need a reviewer's
approval and must be actively maintained.

## ORG-ERR-01: Error handling
<!-- meta: rule_id=ORG-ERR-01; mandatory=true; cwe_id=CWE-396,CWE-209; topic=error-handling -->

Mandatory. Catch specific exceptions, never use bare `except:` or swallow exceptions with
`pass`. Errors returned to clients contain a generic message and a correlation id; details
go to the server log. Resources (files, connections, locks) are released with context
managers or `finally` blocks.

## ORG-LOG-01: Logging
<!-- meta: rule_id=ORG-LOG-01; mandatory=true; cwe_id=CWE-532,CWE-117; topic=logging -->

Mandatory. Use the shared structured (JSON) logger, include the request or scan id, and
never log secrets, tokens or personal data. Use log levels consistently: ERROR for
failures that need action, WARNING for recoverable problems, INFO for business events,
DEBUG off in production. `print` is not allowed in service code.

## ORG-NAM-01: Naming conventions
<!-- meta: rule_id=ORG-NAM-01; mandatory=false; topic=naming -->

Recommended. Python follows PEP 8: `snake_case` for functions and variables, `PascalCase`
for classes, `UPPER_CASE` for constants. JavaScript uses `camelCase` for variables and
functions and `PascalCase` for classes and components. Names describe intent; avoid single
letters (except short loop indexes), and avoid ambiguous names such as `l`, `O` and `I`.

## ORG-QUA-01: Function size and complexity
<!-- meta: rule_id=ORG-QUA-01; mandatory=false; topic=maintainability -->

Recommended. Functions should do one thing, stay under about 50 lines, take at most five
parameters and keep cyclomatic complexity at 10 or below. Split long condition chains into
helper functions or lookup tables. Remove unused imports, variables and dead code.

## ORG-QUA-02: Type hints and documentation
<!-- meta: rule_id=ORG-QUA-02; mandatory=false; topic=maintainability -->

Recommended. Public functions have type hints and a docstring that explains purpose,
parameters and errors raised. Comments explain why, not what. Magic numbers become named
constants.

## ORG-TST-01: Tests for changes
<!-- meta: rule_id=ORG-TST-01; mandatory=false; topic=testing -->

Recommended. Each bug fix includes a regression test and each new feature includes unit
tests for normal, boundary and error cases. Security fixes include a test that the attack
input is rejected.
