from pathlib import Path
import pytest
from sentinel.config import load_security_context
from sentinel.git_diff import get_file_context, parse_unified_diff
from sentinel.models import Severity


SAMPLE_DIFF = """diff --git a/lib/payments.py b/lib/payments.py
index 1111111..2222222 100644
--- a/lib/payments.py
+++ b/lib/payments.py
@@ -1,4 +1,5 @@
 def get_user(cursor, user_id):
-    query = "SELECT * FROM users WHERE id = " + user_id
+    query = f"SELECT * FROM users WHERE id = {user_id}"
+    log_query(query)
     cursor.execute(query)
     return cursor.fetchone()
@@ -20,2 +21,3 @@
 def render_note(note):
+    safe = sanitize_html_input(note)
     return safe
diff --git a/old_module.py b/old_module.py
deleted file mode 100644
index 3333333..0000000
--- a/old_module.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x = 1
-y = 2
diff --git a/package-lock.json b/package-lock.json
index 4444444..5555555
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,2 +1,3 @@
 {
+  "lockfileVersion": 3
}
diff --git a/tests/test_payments.py b/tests/test_payments.py
index 6666666..7777777
--- a/tests/test_payments.py
+++ b/tests/test_payments.py
@@ -1,1 +1,2 @@
 def test_ok():
+    assert True
"""


def test_load_example_config():
    ctx = load_security_context("examples/security-context.yaml")
    assert ctx.app_name == "Payments API"
    assert len(ctx.trust_boundaries) == 2
    assert ctx.custom_sanitizers[0].name == "sanitize_html_input"
    assert ctx.custom_rules[0].severity == Severity.HIGH


def test_load_config_edge_cases(tmp_path: Path):
    default_ctx = load_security_context(None)
    assert default_ctx.app_name == "Unknown Application"

    with pytest.raises(FileNotFoundError):
        load_security_context(tmp_path / "missing.yaml")

    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("", encoding="utf-8")
    assert load_security_context(empty_file).app_name == "Unknown Application"

    list_file = tmp_path / "bad.yaml"
    list_file.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_security_context(list_file)


def test_parse_unified_diff_line_numbers_and_filters():
    diffs_no_custom_ignore = parse_unified_diff(SAMPLE_DIFF)
    assert [d.file_path for d in diffs_no_custom_ignore] == [
        "lib/payments.py",
        "tests/test_payments.py",
    ]

    diffs = parse_unified_diff(SAMPLE_DIFF, ignore_paths=["tests/*"])
    assert len(diffs) == 1
    payments = diffs[0]
    assert payments.file_path == "lib/payments.py"
    assert payments.added_lines == [
        (2, '    query = f"SELECT * FROM users WHERE id = {user_id}"'),
        (3, "    log_query(query)"),
        (22, "    safe = sanitize_html_input(note)"),
    ]
    assert '-    query = "SELECT * FROM users WHERE id = " + user_id' in payments.diff_hunk


def test_get_file_context(tmp_path: Path):
    short_file = tmp_path / "short.py"
    short_file.write_text("line1\nline2\nline3\n", encoding="utf-8")
    assert (
        get_file_context("short.py", line_number=2, repo_path=str(tmp_path))
        == "1: line1\n2: line2\n3: line3"
    )

    long_file = tmp_path / "long.py"
    long_file.write_text("\n".join(f"row_{i}" for i in range(1, 351)), encoding="utf-8")
    ctx = get_file_context("long.py", line_number=100, window=2, repo_path=str(tmp_path))
    assert ctx == (
        "98: row_98\n99: row_99\n100: row_100\n101: row_101\n102: row_102"
    )

    assert get_file_context("nope.py", line_number=1, repo_path=str(tmp_path)) == ""