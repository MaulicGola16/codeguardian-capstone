---
title: SQL Injection Prevention Cheat Sheet (summary)
source: OWASP Cheat Sheet Series - SQL Injection Prevention
url: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
doc_type: owasp
topic: sql-injection
language: any
owasp_id: A03:2021
cwe_id: CWE-89
---

# SQL Injection Prevention

## Why SQL injection happens

SQL injection is possible whenever a program builds a query string by joining fixed SQL
text with data that a user can influence. Characters such as a single quote, a comment
marker (`--`) or a semicolon let the input end the intended value and add new SQL. The
attacker can then read other rows, bypass a login check (`' OR '1'='1`), change data, or,
on some databases, run operating-system commands. String concatenation, `%` formatting,
`str.format` and f-strings are all equally unsafe; escaping by hand is error-prone.

## Primary defence: parameterised queries (prepared statements)

Write the SQL with placeholders and pass the values separately. The database driver sends
the values as data, so they can never change the structure of the query. This is the
default fix and should be used for every query that contains a variable.

Python DB-API (sqlite3 uses `?`, psycopg and MySQL drivers use `%s`):

    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))

The placeholder style differs by driver, but the rule is the same: the second argument
carries the values. Note that `cursor.execute("... %s" % name)` is still concatenation and
is vulnerable; the values must be passed as the separate parameter argument.

## Safe ORM and query-builder use

ORMs such as SQLAlchemy and the Django ORM parameterise automatically when you use their
query APIs (`filter`, `filter_by`, `select().where()`). They become unsafe when raw SQL is
passed through `text()`, `raw()`, `extra()` or `execute()` with string formatting. Use
bound parameters in those calls too, for example `text("... WHERE id = :id")` with
`{"id": user_id}`.

## Identifiers, sort orders and other parts that cannot be parameters

Table names, column names and `ASC`/`DESC` cannot be bound as parameters. Map the user's
choice to a fixed allow-list of known values in code (for example a dictionary from a
public sort key to a column name) and reject anything else. Never insert the raw input.

## Additional defences

Use least privilege: the application's database account should have only the rights it
needs, with no administrative or DDL rights. Validate input type and length with an
allow-list as a second layer. Do not show database error messages to users. Stored
procedures are only safe when they do not build dynamic SQL internally.
