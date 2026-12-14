---
title: Secrets Management Cheat Sheet (summary)
source: OWASP Cheat Sheet Series - Secrets Management
url: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
doc_type: owasp
topic: secrets-management
language: any
owasp_id: A07:2021
cwe_id: CWE-798,CWE-259,CWE-321
---

# Secrets Management

## The problem with hard-coded secrets

Passwords, API keys, tokens, connection strings and private keys written into source code
or committed configuration files are exposed to everyone who can read the repository, its
forks, its build logs and its history. Removing the line later does not remove it from git
history. Hard-coded credentials (CWE-798) are also impossible to rotate without a code
change and are often shared across environments.

## Keep secrets out of code

Load secrets at runtime from a secret store or the environment: Azure Key Vault, AWS
Secrets Manager, HashiCorp Vault, or environment variables injected by the platform. In
Python read them with `os.environ["NAME"]` or a settings library; commit only a template
file (such as `.env.example`) with empty values and git-ignore the real `.env`.

## Prefer identities over secrets

Where the platform supports it, avoid secrets entirely: use managed identities (Azure),
IAM roles (AWS) or workload identity federation, so the application obtains short-lived
tokens without storing any credential.

## Detect and respond

Scan every commit and the full history with a secret scanner (Gitleaks, TruffleHog, GitHub
secret scanning) in a pre-commit hook and in CI. When a secret leaks, treat it as
compromised: revoke or rotate it immediately, then clean history if needed, and check logs
for misuse. Never print secrets in logs or error messages; mask them.

## Rotation and least privilege

Give each secret the narrowest scope it needs, give each environment its own secrets, set
expiry dates, and rotate regularly and automatically where possible.
