"""The verifier: a rule is accepted only if the fix itself proves it right. Runs Semgrep."""
from patchsentinel import rulegen

BEFORE = {"app.py": """from flask import request, send_file
import os

def download_file():
    name = request.args.get("name")
    path = os.path.join("/srv", name)
    return send_file(path)

def preview_file():
    name = request.args.get("name")
    path = os.path.join("/srv", name)
    return send_file(path)
"""}
AFTER = {"app.py": BEFORE["app.py"].replace(
    'import os\n', 'import os\nfrom werkzeug.utils import safe_join\n').replace(
    'def download_file():\n    name = request.args.get("name")\n    path = os.path.join("/srv", name)',
    'def download_file():\n    name = request.args.get("name")\n    path = safe_join("/srv", name)')}
SCOPE = rulegen.fix_scope(BEFORE, AFTER)


def rule(body: str) -> str:
    return "rules:\n- id: t\n  languages: [python]\n  severity: ERROR\n  message: m\n" + body


GOOD = rule("""  mode: taint
  pattern-sources:
    - pattern: request.args.get(...)
  pattern-sanitizers:
    - pattern: safe_join(...)
  pattern-sinks:
    - pattern: send_file($P, ...)
""")


def test_scope_is_only_the_function_the_fix_changed():
    assert SCOPE["changed"] == {"app.py": ["download_file"]}


def test_good_rule_passes_every_check():
    v = rulegen.verify(GOOD, BEFORE, AFTER, SCOPE)
    assert v["passed"] and v["reason"] == ""
    assert v["checks"] == {"rule_valid": True, "matches_before_fix": True,
                           "silent_after_fix": True, "survives_mutation": True}


def test_hits_outside_the_fixed_function_do_not_fail_verification():
    # GOOD also fires on preview_file() after the fix. That is a missed site, not a bad rule.
    assert rulegen.verify(GOOD, BEFORE, AFTER, SCOPE)["checks"]["silent_after_fix"]


def test_rule_tied_to_a_variable_name_fails_the_mutation_check():
    v = rulegen.verify(rule('  pattern: os.path.join("/srv", name)\n'), BEFORE, AFTER, SCOPE)
    assert v["checks"]["matches_before_fix"] and v["checks"]["silent_after_fix"]
    assert not v["checks"]["survives_mutation"] and not v["passed"]
    assert "renamed" in v["reason"]


def test_rule_that_is_too_broad_still_flags_the_fixed_code():
    v = rulegen.verify(rule("  pattern: send_file(...)\n"), BEFORE, AFTER, SCOPE)
    assert not v["checks"]["silent_after_fix"] and not v["passed"]
    assert "still flags the fixed code" in v["reason"]


def test_rule_that_misses_the_bug_is_rejected():
    v = rulegen.verify(rule("  pattern: eval(...)\n"), BEFORE, AFTER, SCOPE)
    assert not v["checks"]["matches_before_fix"] and not v["passed"]


def test_invalid_rule_is_rejected_with_a_reason():
    v = rulegen.verify(rule("  mode: taint\n  pattern-sinks: []\n"), BEFORE, AFTER, SCOPE)
    assert not v["checks"]["rule_valid"] and not v["passed"]
    assert v["reason"].startswith("Semgrep rejected the rule")


def test_clean_corpus_check_rejects_a_noisy_rule(tmp_path, monkeypatch):
    (tmp_path / "clean.py").write_text(
        "from flask import request, send_file\ndef logo():\n    return send_file(request.args.get('f'))\n")
    monkeypatch.setenv("PS_CLEAN_CORPUS", str(tmp_path))
    v = rulegen.verify(GOOD, BEFORE, AFTER, SCOPE)
    assert v["checks"]["silent_on_clean_corpus"] is False and not v["passed"]
    assert not (tmp_path / ".semgrepignore").exists()      # a user's folder is never written to

    (tmp_path / "clean.py").write_text("def add(a, b):\n    return a + b\n")
    assert rulegen.verify(GOOD, BEFORE, AFTER, SCOPE)["passed"]


def test_mutation_renames_parameters_and_locals_but_not_globals():
    src = {"a.py": "TOTAL = 0\ndef f(x, *rest, key=None, **more):\n    global TOTAL\n    y = x\n    TOTAL = y\n    return y\n"}
    out = rulegen.mutate(src, {"a.py": ["f"]})["a.py"]
    assert "def f(x_mut, *rest_mut, key_mut=None, **more_mut)" in out
    assert "y_mut = x_mut" in out and "TOTAL = y_mut" in out and "TOTAL_mut" not in out


def test_semgrep_scans_test_and_vendor_folders(tmp_path):
    code = BEFORE["app.py"]
    for rel in ("app/a.py", "tests/a.py", "vendor/lib/a.py"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(code)
    paths = {h["path"] for h in rulegen.run_semgrep(GOOD, tmp_path)["hits"]}
    assert paths == {"app/a.py", "tests/a.py", "vendor/lib/a.py"}
