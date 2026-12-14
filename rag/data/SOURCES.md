# Knowledge base sources

Every document in this folder is a short summary written for CodeGuardian AI, not a copy
of the original. Each file's front matter records its source and URL, and each chunk keeps
them, so agents can cite where guidance came from.

| File | Based on | URL |
|---|---|---|
| owasp/owasp-top-10-2021.md | OWASP Top 10 (2021) | https://owasp.org/Top10/ |
| owasp/cheatsheet-sql-injection.md | OWASP SQL Injection Prevention Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html |
| owasp/cheatsheet-os-command-injection.md | OWASP OS Command Injection Defense Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html |
| owasp/cheatsheet-deserialization.md | OWASP Deserialization Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html |
| owasp/cheatsheet-password-storage.md | OWASP Password Storage Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html |
| owasp/cheatsheet-secrets-management.md | OWASP Secrets Management Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html |
| owasp/cheatsheet-xss.md | OWASP Cross Site Scripting Prevention Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html |
| owasp/cheatsheet-logging.md | OWASP Logging Cheat Sheet | https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html |
| cwe/cwe-selected.md | MITRE CWE entries (one link per section) | https://cwe.mitre.org/ |
| language/python-secure-coding.md | Python docs security notes, OWASP, Bandit rules | https://docs.python.org/3/library/security_warnings.html |
| language/javascript-secure-coding.md | OWASP Node.js and DOM-based XSS cheat sheets | https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html |
| org/org-coding-standards.md | Sample organisation standards (replace with the trainer's sample) | internal |
| fixes/remediation-patterns.md | CodeGuardian before/after fix examples | internal |

## Adding a document

1. Add a Markdown file with front matter (`title`, `source`, `url`, `doc_type`, `topic`,
   `language`, and optionally `cwe_id`, `owasp_id`, `mandatory`).
2. Use one `## heading` per section, rule, weakness or fix pair. Override metadata for a
   section with `<!-- meta: cwe_id=CWE-89; owasp_id=A03:2021 -->` under its heading.
3. Run `python -m rag.ingest --dry-run` to check it, then `python -m rag.ingest`.
