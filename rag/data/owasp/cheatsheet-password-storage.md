---
title: Password Storage Cheat Sheet (summary)
source: OWASP Cheat Sheet Series - Password Storage
url: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
doc_type: owasp
topic: password-storage
language: any
owasp_id: A02:2021
cwe_id: CWE-916,CWE-328,CWE-759
---

# Password Storage

## Hashing, not encryption

Passwords should be stored with a one-way hash so that even the application cannot
recover them. Encryption is reversible and only makes sense when the original value must
be recovered, which is never true for a user's login password.

## Why MD5, SHA-1 and plain SHA-256 are not enough

General-purpose hash functions such as MD5, SHA-1 and SHA-256 are designed to be fast.
Modern GPUs compute billions of them per second, so a stolen table of fast hashes can be
cracked quickly, especially without a salt where precomputed rainbow tables work. MD5 and
SHA-1 are also broken for collision resistance. Using `hashlib.md5(password)` or
`hashlib.sha1(password)` to store passwords is a weak-hash vulnerability (CWE-328 and
CWE-916).

## Recommended algorithms

Use a slow, salted, adaptive password-hashing function:
Argon2id (first choice, with at least 19 MiB memory and 2 iterations), scrypt, bcrypt
(work factor 10 or more, input limited to 72 bytes) or PBKDF2-HMAC-SHA256 (600,000 or more
iterations) where FIPS compliance is required. These functions add a unique random salt
per password automatically and let you raise the cost over time.

## Python and Node.js examples

In Python use `argon2-cffi` (`PasswordHasher().hash(pw)` and `.verify(hash, pw)`), the
`bcrypt` package, or `hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)` with a salt from
`secrets.token_bytes(16)`. In Node.js use the `argon2` or `bcrypt` packages, or
`crypto.scrypt`. Compare hashes with a constant-time function such as
`hmac.compare_digest`.

## Upgrading legacy hashes

When moving from a weak hash, rehash each password with the new algorithm at the user's
next successful login, or wrap the old hash inside the new function immediately.
