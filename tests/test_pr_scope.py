"""Diff-aware PR gating (Phase 13): changed lines, scoped policy, published summary."""

from __future__ import annotations

import asyncio

from common.models import Severity
from services.agents.skills import decide_pr
from services.pr_gate_agent.policy import Decision, decide
from services.pr_gate_agent.publisher import summary_markdown
from services.pr_gate_agent.scope import ChangeScope, changed_lines

EDIT = """diff --git a/app/db.py b/app/db.py
index 1111111..2222222 100644
--- a/app/db.py
+++ b/app/db.py
@@ -10,4 +10,6 @@ def find(id):
     return row


+def search(term):
+    return db.execute(f"SELECT * FROM t WHERE n = '{term}'")
 x = 1
"""

NEW_FILE = """diff --git a/app/new.py b/app/new.py
new file mode 100644
--- /dev/null
+++ b/app/new.py
@@ -0,0 +1,2 @@
+import os
+os.system(input())
\\ No newline at end of file
"""

DELETED_LINE = """diff --git a/app/web.py b/app/web.py
--- a/app/web.py
+++ b/app/web.py
@@ -20,3 +20,2 @@ def handler(name):
     name = request.args["name"]
-    name = escape(name)
     return render(name)
"""

REMOVED_FILE = """diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,1 +0,0 @@
-print(1)
"""

# An added line whose text looks like a file header must still count for the real file.
HEADER_LOOKALIKE = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,2 +1,4 @@
 a = 1
+++ b/other.py
+eval(input())
 b = 2
"""


def test_changed_lines_of_an_edit_count_only_added_lines():
    assert changed_lines(EDIT) == {"app/db.py": {13, 14}}


def test_new_file_marks_every_line_and_ignores_no_newline_marker():
    assert changed_lines(NEW_FILE) == {"app/new.py": {1, 2}}


def test_deletion_marks_the_lines_around_it():
    assert changed_lines(DELETED_LINE) == {"app/web.py": {20, 21}}


def test_deleted_file_has_no_lines():
    assert changed_lines(REMOVED_FILE) == {}


def test_header_lookalike_inside_a_hunk_is_code():
    assert changed_lines(HEADER_LOOKALIKE) == {"x.py": {2, 3}}


def test_several_files_in_one_diff():
    lines = changed_lines(EDIT + NEW_FILE)
    assert lines == {"app/db.py": {13, 14}, "app/new.py": {1, 2}}


def test_scope_needs_files_and_diff():
    assert ChangeScope.from_pr(None, EDIT) is None
    assert ChangeScope.from_pr(["app/db.py"], None) is None
    assert ChangeScope.from_pr(["app/db.py"], EDIT) is not None


def test_touches_within_context_lines_only():
    scope = ChangeScope.from_pr(["app/db.py"], EDIT)
    assert scope.touches("app/db.py", 14, 14)
    assert scope.touches("app/db.py", 17, 17)  # 3 lines below the change
    assert not scope.touches("app/db.py", 18, 18)
    assert scope.touches("app/db.py", 1, 40)  # a range that spans the change
    assert not scope.touches("app/db.py", 1, 9)


def test_unchanged_neighbour_file_is_not_touched():
    scope = ChangeScope.from_pr(["app/db.py"], EDIT)
    assert not scope.touches("app/api.py", 14, 14)


def test_changed_file_without_line_information_fails_closed():
    scope = ChangeScope.from_pr(["app/db.py", "app/blob.bin"], EDIT)
    assert scope.touches("app/blob.bin", 500, 500)


def test_finding_in_changed_lines_blocks(make_finding):
    scope = ChangeScope.from_pr(["app/db.py"], EDIT)
    f = make_finding(file_path="app/db.py", start_line=14, end_line=14)
    r = decide([f], scope=scope)
    assert r.decision is Decision.BLOCK
    assert [x.id for x in r.blocking] == [f.id] and r.pre_existing == []


def test_finding_in_untouched_code_is_a_pre_existing_warning(make_finding):
    scope = ChangeScope.from_pr(["app/db.py"], EDIT)
    f = make_finding(file_path="app/db.py", start_line=2, end_line=3)
    r = decide([f], scope=scope)
    assert r.decision is Decision.APPROVE_WITH_WARNINGS
    assert r.review_event == "APPROVE" and r.blocking == []
    assert [x.id for x in r.pre_existing] == [f.id]
    assert "did not change" in " ".join(r.reasons)


def test_without_scope_every_finding_counts(make_finding):
    f = make_finding(file_path="app/db.py", start_line=2, end_line=3)
    assert decide([f]).decision is Decision.BLOCK


def test_mixed_new_and_pre_existing(make_finding):
    scope = ChangeScope.from_pr(["app/db.py"], EDIT)
    new = make_finding(id="CG-NEW", file_path="app/db.py", start_line=14, end_line=14)
    old = make_finding(id="CG-OLD", file_path="app/api.py", start_line=5, end_line=5)
    minor = make_finding(id="CG-MIN", severity=Severity.MINOR, file_path="app/api.py")
    r = decide([new, old, minor], scope=scope)
    assert r.decision is Decision.BLOCK
    assert [x.id for x in r.blocking] == ["CG-NEW"]
    assert [x.id for x in r.pre_existing] == ["CG-OLD"]
    assert {x.id for x in r.warnings} == {"CG-OLD", "CG-MIN"}


def test_failed_scan_still_blocks_with_scope():
    scope = ChangeScope.from_pr(["app/db.py"], EDIT)
    assert decide([], scan_ok=False, scope=scope).decision is Decision.BLOCK


def test_skill_scopes_only_when_given_files_and_diff(make_finding):
    f = make_finding(file_path="app/db.py", start_line=2, end_line=3).model_dump(mode="json")
    scoped = asyncio.run(
        decide_pr(
            {"findings": [f], "scan_ok": True, "changed_files": ["app/db.py"], "diff": EDIT},
            None,
        )
    )
    assert scoped["decision"] == "approve_with_warnings"
    assert scoped["pre_existing"] == [f["id"]]
    unscoped = asyncio.run(decide_pr({"findings": [f], "scan_ok": True}, None))
    assert unscoped["decision"] == "block"


def test_summary_lists_pre_existing_separately(make_finding):
    old = make_finding(id="CG-OLD", title="Old SQL injection").model_dump(mode="json")
    minor = make_finding(id="CG-MIN", title="Loose typing", severity=Severity.MINOR)
    md = summary_markdown(
        {
            "decision": "approve_with_warnings",
            "reasons": ["x"],
            "blocking": [],
            "pre_existing": ["CG-OLD"],
        },
        [old, minor.model_dump(mode="json")],
        None,
    )
    assert "**Blocking findings**" not in md
    pre, warn = md.index("**Pre-existing**"), md.index("**Warnings**")
    assert pre < md.index("Old SQL injection") < warn < md.index("Loose typing")
    assert md.count("Old SQL injection") == 1
