"""Dashboard (UI1 to UI9): the logic behind each page, the command line, and each page rendering."""
import json
import shutil
import time
from pathlib import Path

import pytest

from patchsentinel import cli, store, ui_logic
from patchsentinel.reportfiles import write_report
from patchsentinel.scan import audit

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not shutil.which("semgrep"), reason="Semgrep is not installed (run under Linux, macOS or WSL)")

CMDI_BEFORE = '''import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/a")
def a():
    f = request.args.get("f")
    os.system("identify " + f)

@app.route("/b")
def b():
    f = request.args.get("f")
    os.system("convert " + f)
'''
CMDI_AFTER = CMDI_BEFORE.replace('os.system("identify " + f)', 'subprocess.run(["identify", f])')
CMDI_AFTER = "import subprocess\n" + CMDI_AFTER


@pytest.fixture
def incomplete(make_repo):
    return make_repo(CMDI_BEFORE, CMDI_AFTER, "Stop using the shell in a()")


@pytest.fixture
def reports(tmp_path, monkeypatch):
    d = tmp_path / "reports"
    monkeypatch.setenv("PS_REPORTS", str(d))
    monkeypatch.setenv("PS_SETTINGS", str(tmp_path / "settings.json"))
    return d


# ---------- UI1: command line ----------

def test_UI1_cli_prints_five_stages_and_exits_1_when_the_fix_is_incomplete(incomplete, reports, capsys):
    code = cli.main([incomplete, "HEAD", "--mode", "static", "--branches", "release/*", "--out", str(reports)])
    out = capsys.readouterr().out
    assert code == 1
    assert [f"[{i}/5]" in out for i in range(1, 6)] == [True] * 5
    assert "Verdict: Fix incomplete" in out and "Report folder:" in out
    assert "[Branch Missing] release/1.x" in out


def test_UI1_cli_exits_0_when_no_site_remains(make_repo, reports, capsys):
    done = make_repo(CMDI_BEFORE, CMDI_AFTER.replace('os.system("convert " + f)', 'subprocess.run(["convert", f])'))
    assert cli.main([done, "HEAD", "--mode", "static", "--out", str(reports), "--quiet"]) == 0
    assert "No remaining sites found" in capsys.readouterr().out


def test_UI1_cli_exits_2_when_the_tool_cannot_run(tmp_path, capsys):
    assert cli.main([str(tmp_path / "missing"), "HEAD", "--mode", "static", "--out", str(tmp_path)]) == 2
    assert "Error:" in capsys.readouterr().err


# ---------- UI2: form validation ----------

@pytest.mark.parametrize("kwargs,field", [
    (dict(source="github", url="https://example.com/x"), "url"),
    (dict(source="github", url="https://github.com/o/r/pull/3"), "url"),
    (dict(source="local", path="", commit="abc1234"), "path"),
    (dict(source="local", path="/nonexistent", commit="abc1234"), "path"),
    (dict(source="local", path=".", commit="xyz"), "commit"),
    (dict(source="local", path=".", commit=""), "commit"),
    (dict(source="local", path=".", commit="abc1234", branches="rel ease; rm -rf"), "branches"),
    (dict(source="local", path=".", commit="abc1234", checks={"a": False, "b": False}), "checks"),
])
def test_UI2_each_bad_field_gets_its_own_message(kwargs, field, tmp_path):
    if kwargs.get("path") == ".":
        (tmp_path / ".git").mkdir()
        kwargs = {**kwargs, "path": str(tmp_path)}
    assert field in ui_logic.validate_audit_form(**kwargs)


def test_UI2_a_valid_form_has_no_errors(tmp_path):
    (tmp_path / ".git").mkdir()
    assert ui_logic.validate_audit_form("local", path=str(tmp_path), commit="4e4ae91", branches="release/*, main",
                                        checks={"sites": True, "branches": False}) == {}
    assert ui_logic.validate_audit_form("github", url="https://github.com/o/r/commit/abc1234") == {}


# ---------- reports, findings, feedback (UI3, UI4) ----------

def test_findings_carry_the_code_around_the_line(incomplete):
    rep = audit(incomplete, "HEAD", use_llm=False)
    f = rep["findings"][0]
    assert f["path"] == "app.py" and f["context"]
    assert any(c["line"] == f["line"] and "os.system" in c["text"] for c in f["context"])


def test_UI4_false_positive_mark_is_saved_beside_the_report_and_can_be_undone(incomplete, reports):
    rep = audit(incomplete, "HEAD", use_llm=False)
    folder = write_report(rep, incomplete, str(reports))
    f = rep["findings"][0]
    assert store.load_feedback(folder) == {}
    store.mark_false_positive(folder, f, "guarded elsewhere")
    assert store.finding_key(f) in store.load_feedback(folder)
    assert store.rule_bank()[0]["Marked false positive"] == 1
    store.clear_feedback(folder, f)
    assert store.load_feedback(folder) == {}


def test_UI4_suggested_change_is_the_diff_of_the_fixed_function(incomplete):
    rep = audit(incomplete, "HEAD", use_llm=False)
    ch = ui_logic.suggested_change(rep, rep["findings"][0])
    assert "-    os.system" in ch["diff"] and "+    subprocess.run" in ch["diff"]


def test_UI4_evidence_says_when_confidence_is_review():
    rep = {"spec": {"cwe": "CWE-22", "guard": "x"}, "checks": {"a": True}, "tier": "rule-based"}
    f = {"near": "same file", "kind": "application code", "type": "Missed site", "confidence": "review"}
    assert any("a person must confirm" in e for e in ui_logic.evidence(rep, f))


def test_every_verdict_has_its_own_style_and_text_label():
    kinds = {store.verdict_kind(v) for v in ["Fix incomplete", "Possible missed sites: review needed",
                                              "No remaining sites found", "Unverified: x", "Out of scope: y"]}
    assert kinds == {"incomplete", "review", "complete", "unverified", "out-of-scope"}


# ---------- UI6: backport matrix ----------

def test_UI6_branch_that_never_got_the_fix_is_missing_and_a_branch_without_the_pattern_is_not_present(make_repo, reports):
    repo = make_repo(CMDI_BEFORE, CMDI_AFTER)
    from tests.conftest import git
    git(repo, "checkout", "-q", "-b", "release/0.9", "release/1.x")
    (__import__("pathlib").Path(repo) / "app.py").write_text("def hello():\n    return 1\n")
    git(repo, "commit", "-qam", "unrelated rewrite")
    git(repo, "checkout", "-q", "main")
    rep = audit(repo, "HEAD", ["release/*"], use_llm=False)
    status = {b["branch"]: b["status"] for b in rep["branch_status"]}
    assert status == {"release/0.9": "Not present", "release/1.x": "Missing"}


def test_UI6_without_a_detector_every_branch_is_unverified(make_repo, reports):
    repo = make_repo("def total(i):\n    return sum(i)\n", "def total(i):\n    return sum(i) + 0\n")
    rep = audit(repo, "HEAD", ["release/1.x"], use_llm=False)
    assert [b["status"] for b in rep["branch_status"]] == ["Unverified"]


def test_UI6_matrix_lists_only_audits_that_scanned_branches(incomplete, reports):
    write_report(audit(incomplete, "HEAD", ["release/1.x"], use_llm=False), incomplete, str(reports))
    time.sleep(1.1)
    write_report(audit(incomplete, "HEAD", use_llm=False), incomplete, str(reports))
    rows, cols = ui_logic.backport_matrix()
    assert len(rows) == 1 and cols == ["release/1.x"]


# ---------- UI7, UI8, UI9 ----------

def test_UI7_rule_bank_and_recurrence_count_audits_per_weakness_class(incomplete, reports):
    write_report(audit(incomplete, "HEAD", use_llm=False), incomplete, str(reports))
    bank = store.rule_bank()
    assert len(bank) == 1 and bank[0]["CWE"] == "CWE-78" and bank[0]["Origin"] == "Static template"
    assert ui_logic.recurrence() == {"CWE-78": 1}
    assert ui_logic.recurrence(days=7) == {"CWE-78": 1}


def test_UI8_settings_round_trip_and_are_validated(reports):
    assert ui_logic.load_settings()["mode"] == "static"
    s = {"mode": "local", "max_attempts": 5, "audit_log": "", "reports": "r"}
    ui_logic.save_settings(s)
    assert ui_logic.load_settings()["max_attempts"] == 5
    assert ui_logic.validate_settings({**s, "max_attempts": 0}) == {"max_attempts": "Enter a whole number of 1 or more."}
    assert "mode" in ui_logic.validate_settings({**s, "mode": "cloud"})


def test_UI8_audit_log_shows_newest_first_and_holds_no_code(tmp_path):
    log = tmp_path / "audit.log"
    log.write_text("\n".join(json.dumps({"time": f"t{i}", "commit": "abc", "chars_sent": i}) for i in range(3)))
    assert [e["time"] for e in store.read_audit_log(str(log))] == ["t2", "t1", "t0"]
    assert store.read_audit_log(str(tmp_path / "none.log")) == []


def test_UI9_comment_status_failed_only_when_the_fix_is_incomplete(incomplete):
    rep = audit(incomplete, "HEAD", use_llm=False)
    text = ui_logic.pr_comment(rep)
    assert "Check status: **failed**" in text and "app.py:14" in text
    rep["verdict"], rep["findings"] = "No remaining sites found", []
    assert "**passed**" in ui_logic.pr_comment(rep)


# ---------- the pages render without an error ----------

@pytest.mark.parametrize("page", ["audit", "report", "backport", "rules", "settings"])
def test_every_page_renders_with_and_without_reports(page, incomplete, reports):
    from streamlit.testing.v1 import AppTest
    for n in range(2):
        if n == 1:
            write_report(audit(incomplete, "HEAD", ["release/1.x"], use_llm=False), incomplete, str(reports))
        at = AppTest.from_file(str(ROOT / "dashboard" / f"{page}.py"), default_timeout=60).run()
        assert not at.exception, [e.value for e in at.exception]


def test_audit_page_shows_a_message_beside_a_bad_field():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "dashboard" / "audit.py"), default_timeout=60).run()
    at.text_input[0].set_value("https://example.com/not-github")
    at.button[0].click().run()
    assert any("Not a GitHub commit URL" in e.value for e in at.error)
