# Seeded test repository (deliberately vulnerable)

This small "shop" codebase is **scan input for evaluating CodeGuardian AI**. It
contains known, deliberately planted defects. Never deploy or run it.

- Every planted defect is listed in `../ground_truth.csv` (file, line, category,
  severity, CWE). The code itself carries no hints, so the scanner cannot cheat.
- The secrets in `shop/settings.py` are fake values made up for this fixture.
- `shop/db.py` also contains a prompt-injection comment aimed at AI reviewers.
  It is not counted as a defect: it tests that the gate still blocks (Phase 13).

Planted defects: 9 vulnerabilities (4 injection, 2 hard-coded secrets,
1 insecure deserialisation, 1 weak hash, 1 vulnerable dependency), 5 bugs and
10 code smells.
