# Phase 7 checkpoint (Cosmos DB, repository id `seeded-6bf209`)

## Run 1

```
run run-1ac66db8ab3f: 21 findings (21 new, 0 existing), 0 fixed since last scan, 0 suppressed; complete=True; report checks passed
  [new     ] critical shop/db.py:16  SQL statement built with string formatting  (semgrep-59a29618b2)
  [new     ] critical shop/db.py:30  SQL statement built with string formatting  (semgrep-f2c185793f)
  [new     ] critical shop/ops.py:10  subprocess call with shell=True  (semgrep-a556156f6c)
  [new     ] critical shop/ops.py:15  os.system with a built command string runs through the shell; input ca  (semgrep-6e4b921836)
  [new     ] critical shop/sessions.py:10  pickle can run arbitrary code while loading  (semgrep-a1b7753f20)
  [new     ] critical shop/sessions.py:14  Use of weak MD5 hash for security  (bandit-6acac250ee)
  [new     ] critical shop/settings.py:8  A credential is hard-coded in source  (semgrep-f51c2a706d)
  [new     ] critical shop/settings.py:9  A credential is hard-coded in source  (semgrep-0ccae197f1)
  [new     ] major    requirements.txt:1  Vulnerable dependency pyyaml 5.3.1  (pip-audit-e4c3cd2a3c)
  [new     ] major    shop/cart.py:4  Do not use mutable data structures for parameter defaults  (ruff-4918c89b9c)
  [new     ] major    shop/cart.py:9  Off-by-one error in cart_total function loop  (LLM-9dcd4fb88a6a)
  [new     ] minor    shop/cart.py:17  Use a context manager for opening files  (ruff-da138dec82)
  [new     ] minor    shop/db.py:36  Database connection not closed in count_orders  (LLM-f94355a3cf0f)
  [new     ] minor    shop/db.py:43  Potential None dereference in get_user_email  (LLM-dfc8c55e464e)
  [new     ] minor    shop/reports.py:44  Unreachable code after return in monthly_total  (LLM-f8e61fc38092)
  [new     ] minor    shop/settings.py:3  `json` imported but unused  (ruff-7ae1db0899)
  [new     ] info     shop/cart.py:46  Comparison to `None` should be `cond is None`  (ruff-8795c20f74)
  [new     ] info     shop/reports.py:13  Ambiguous variable name: `l`  (ruff-d9f543ea21)
  [new     ] info     shop/reports.py:17  Too many parameters in function definition (8 > 5)  (ruff-3dd3fa78d5)
  [new     ] info     shop/reports.py:25  `order_status_label` is too complex (6 > 5)  (ruff-6ab51ae824)
  [new     ] info     shop/reports.py:41  Local variable `count` is assigned to but never used  (ruff-0b71f6df60)
```

## Feedback

`POST /feedback` → 201: `ruff-7ae1db0899` (`json` imported but unused) marked `false_positive` by dev@example.com at 2026-12-14T10:23:51+00:00, fingerprint `7ae1db0899e0423f80ea6c17314bb1d2`.

## Run 2

```
run run-35cc1d76c48a: 20 findings (0 new, 20 existing), 0 fixed since last scan, 1 suppressed; complete=True; report checks passed
  [existing] critical shop/db.py:16  SQL statement built with string formatting  (semgrep-59a29618b2)
  [existing] critical shop/db.py:30  SQL statement built with string formatting  (semgrep-f2c185793f)
  [existing] critical shop/ops.py:10  subprocess call with shell=True  (semgrep-a556156f6c)
  [existing] critical shop/ops.py:15  os.system with a built command string runs through the shell; input ca  (semgrep-6e4b921836)
  [existing] critical shop/sessions.py:10  pickle can run arbitrary code while loading  (semgrep-a1b7753f20)
  [existing] critical shop/sessions.py:14  Use of weak MD5 hash for security  (bandit-6acac250ee)
  [existing] critical shop/settings.py:8  A credential is hard-coded in source  (semgrep-f51c2a706d)
  [existing] critical shop/settings.py:9  A credential is hard-coded in source  (semgrep-0ccae197f1)
  [existing] major    requirements.txt:1  Vulnerable dependency pyyaml 5.3.1  (pip-audit-e4c3cd2a3c)
  [existing] major    shop/cart.py:4  Do not use mutable data structures for parameter defaults  (ruff-4918c89b9c)
  [existing] major    shop/cart.py:9  Off-by-one error in cart_total function  (LLM-9dcd4fb88a6a)
  [existing] minor    shop/cart.py:17  Use a context manager for opening files  (ruff-da138dec82)
  [existing] minor    shop/db.py:36  Database connection not closed on all paths in count_orders  (LLM-f94355a3cf0f)
  [existing] minor    shop/db.py:43  Potential None dereference in get_user_email  (LLM-dfc8c55e464e)
  [existing] minor    shop/reports.py:44  Unreachable code after return statement in monthly_total  (LLM-f8e61fc38092)
  [existing] info     shop/cart.py:46  Comparison to `None` should be `cond is None`  (ruff-8795c20f74)
  [existing] info     shop/reports.py:13  Ambiguous variable name: `l`  (ruff-d9f543ea21)
  [existing] info     shop/reports.py:17  Too many parameters in function definition (8 > 5)  (ruff-3dd3fa78d5)
  [existing] info     shop/reports.py:25  `order_status_label` is too complex (6 > 5)  (ruff-6ab51ae824)
  [existing] info     shop/reports.py:41  Local variable `count` is assigned to but never used  (ruff-0b71f6df60)
  [suppressed] shop/settings.py:3  `json` imported but unused  (ruff-7ae1db0899)
```

## Checks

- PASS: findings from run 1 are tagged 'existing' in run 2
- PASS: false positive is not in the main list
- PASS: false positive is listed under 'suppressed'
- PASS: run 2 report passes the mechanical checks

Run 2: 20 existing (16 from static analysers), 0 new, 0 fixed since run 1, 1 suppressed. New and fixed entries come from LLM findings whose quoted code differs between runs, which changes their fingerprint.

Runs stored for `seeded-6bf209`: 2; findings in memory: 21.
