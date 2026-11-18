"""Acceptance tests, one per user story of Chapter 3 of the project report (E1-US1 ... E11-US3).

Test names carry the story ID. A story that is not built yet is SKIPPED with the reason, and a
story that is only partly built is marked xfail, so a run of this file is the traceability table:

    python -m pytest tests/test_user_stories.py -v -rsx
"""
import csv
import json
import socket
import subprocess

import pytest
import yaml

from conftest import git, write
from patchsentinel import gitutil, llm, privacy, rulegen
from patchsentinel.gitutil import GitError
from patchsentinel.reportfiles import write_report
from patchsentinel.sarif import to_sarif
from patchsentinel.scan import audit
from test_audit import FIXED_VIEW, FLASK, SAFE_IMPORT, VIEW, run, sites

BEFORE = FLASK + VIEW.format("download") + VIEW.format("preview")
AFTER = FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + VIEW.format("preview")


def not_built(reason):
    return pytest.mark.skip(reason="not built: " + reason)


# ===== E1 Fix ingestion =====

def test_E1_US1_changed_functions_are_listed_with_before_and_after_code(make_repo):
    r = run(make_repo(BEFORE, AFTER))
    (c,) = r["changed_functions"]
    assert (c["path"], c["function"]) == ("app.py", "download_file")
    assert "os.path.join(BASE, name)" in c["before"] and "safe_join(BASE, name)" in c["after"]


def test_E1_US2_github_url_is_parsed_and_bad_urls_give_a_clear_error():
    assert gitutil.parse_github_url("https://github.com/dpgaspar/Flask-AppBuilder/commit/0379d55") == \
        ("dpgaspar", "Flask-AppBuilder", "commit", "0379d55")
    for bad in ("https://example.com/a/b/commit/abc", "not a url", "https://github.com/a/b"):
        with pytest.raises(GitError, match="Not a GitHub commit URL"):
            gitutil.parse_github_url(bad)
    with pytest.raises(GitError, match="Pull-request URLs are not supported yet"):
        gitutil.fetch_github("https://github.com/a/b/pull/12", "/tmp")


@pytest.mark.skipif(not __import__("os").getenv("PS_NETWORK_TESTS"), reason="set PS_NETWORK_TESTS=1 to run (needs network)")
def test_E1_US2_inaccessible_repository_is_reported(tmp_path):
    with pytest.raises(GitError, match="not found or not accessible"):
        gitutil.fetch_github("https://github.com/no-such-owner-xyz/no-such-repo-xyz/commit/abc1234", tmp_path)


def test_E1_US3_commit_with_no_python_is_out_of_scope_and_nothing_runs(make_repo):
    r = run(make_repo({"a.js": "x\n", "README.md": "a\n"}, {"a.js": "y\n", "README.md": "b\n"}))
    assert r["verdict"].startswith("Out of scope") and r["rule_yaml"] == "" and r["findings"] == []


@pytest.mark.xfail(strict=True, reason="partly built: only non-Python is 'Out of scope'. A Python fix for a weakness "
                                       "outside the four types is reported 'Unverified', because the tool cannot yet tell them apart")
def test_E1_US3_weakness_outside_the_four_types_is_out_of_scope(make_repo):
    xss = "def page(name):\n    return '<h1>' + name + '</h1>'\n"
    r = run(make_repo(xss, xss.replace("name +", "escape(name) +")))
    assert r["verdict"].startswith("Out of scope")


# ===== E2 Static analysis and rules =====

def test_E2_US1_fix_specification_comes_from_the_code_without_any_llm(make_repo, monkeypatch):
    monkeypatch.setattr(llm, "ask", lambda *a, **k: pytest.fail("a language model was called"))
    spec = run(make_repo(BEFORE, AFTER))["spec"]
    assert spec["cwe"] == "CWE-22" and spec["guard"].startswith("safe_join") and "send_file" in spec["sink"]
    assert spec["source"] and spec["invariant"]


def test_E2_US2_rule_is_valid_semgrep_yaml_built_from_a_template(make_repo):
    r = run(make_repo(BEFORE, AFTER))
    rule = yaml.safe_load(r["rule_yaml"])["rules"][0]
    assert r["tier"] == "rule-based" and r["checks"]["rule_valid"] and rule["mode"] == "taint"
    assert rule["pattern-sources"] and rule["pattern-sinks"] and rule["pattern-sanitizers"]


@not_built("ML classifier (UniXcoder) of weakness type and fix pattern")
def test_E2_US3_classifier():
    pass


@pytest.mark.parametrize("name,head,line", [
    ("flask", "import os\nfrom flask import request\n", "    f = request.args.get('f')\n"),
    ("django", "import os\n", "    f = request.GET.get('f')\n"),
    ("fastapi", "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n", None)])
def test_E2_US4_framework_request_inputs_are_untrusted_sources(make_repo, name, head, line):
    if name == "fastapi":
        fn = '@app.get("/{0}")\nasync def {0}(f: str):\n    os.system("ls " + {1})\n'
    else:
        fn = "def {0}(request):\n" + line + "    os.system('ls ' + {1})\n"
    r = run(make_repo(head + fn.format("a", "f") + fn.format("b", "f"),
                      head + "from shlex import quote\n" + fn.format("a", "quote(f)") + fn.format("b", "f")))
    assert r["verified"] and r["spec"]["cwe"] == "CWE-78" and sites(r) == ["b"]


# ===== E3 Agentic fallback =====

@not_built("Fix Analyst agent: llm.py is written but has never been run")
def test_E3_US1_fix_analyst_agent():
    pass


@not_built("rule bank")
def test_E3_US2_rule_bank():
    pass


@not_built("orchestrator with token and time budgets")
def test_E3_US3_orchestrator_budget():
    pass


# ===== E4 Verification =====

def test_E4_US1_rule_that_matches_both_versions_is_rejected(make_repo):
    repo = make_repo(BEFORE, AFTER)
    always = "rules:\n- id: any-send-file\n  languages: [python]\n  severity: WARNING\n  message: m\n  pattern: send_file(...)\n"
    r = run(repo, rule_yaml=always)
    assert not r["verified"] and r["checks"]["matches_before_fix"] and not r["checks"]["silent_after_fix"]
    assert r["verdict"].startswith("Unverified")


def test_E4_US1_rule_that_fits_the_fix_is_accepted(make_repo):
    r = run(make_repo(BEFORE, AFTER))
    assert r["checks"]["matches_before_fix"] and r["checks"]["silent_after_fix"]


@pytest.mark.xfail(strict=True, reason="partly built: 1 mutation (rename every variable) of the 12 in the story "
                                       "(reordered statements and helper wrappers are missing)")
def test_E4_US2_twelve_mutations():
    assert len([m for m in dir(rulegen) if m.startswith("mutation_")]) >= 12


def test_E4_US2_rule_tied_to_variable_names_is_rejected(make_repo):
    named = ("rules:\n- id: tied-to-names\n  languages: [python]\n  severity: WARNING\n  message: m\n"
             "  pattern: send_file(path)\n")
    r = run(make_repo(BEFORE, AFTER), rule_yaml=named)
    assert not r["checks"]["survives_mutation"] or not r["verified"]


def test_E4_US3_rule_that_fires_on_clean_code_is_rejected(make_repo, tmp_path, monkeypatch):
    clean = tmp_path / "clean"
    write(clean, {"ok.py": FLASK + VIEW.format("home")})               # looks vulnerable to the rule: noisy rule
    monkeypatch.setenv("PS_CLEAN_CORPUS", str(clean))
    r = run(make_repo(BEFORE, AFTER))
    assert not r["verified"] and r["checks"]["silent_on_clean_corpus"] is False


def test_E4_US4_unverified_audit_lists_similar_functions_marked_unverified(make_repo):
    helper = "def {0}(self, item_id):\n    check_ok(item_id)\n    data = load(item_id)\n    return render(data)\n\n"
    before = ("def read(item_id):\n    data = load(item_id)\n    return render(data)\n\n"
              + helper.format("show") + "def unrelated():\n    return 1\n")
    after = before.replace("def read(item_id):\n    data", "def read(item_id):\n    if '..' in item_id:\n        return None\n    data")
    r = run(make_repo(before, after))
    assert r["verdict"].startswith("Unverified") and not r["verified"]
    assert [s["function"] for s in r["suggestions"]] == ["show"]
    assert all(s["type"] == "Similar function (unverified)" for s in r["suggestions"]) and len(r["suggestions"]) <= 10


# ===== E5 Missed sites =====

def test_E5_US1_missed_site_has_file_and_line_and_patched_site_is_marked(make_repo):
    r = run(make_repo(BEFORE, AFTER))
    (f,) = [x for x in r["findings"] if x["type"] == "Missed site"]
    assert (f["path"], f["function"], f["line"]) == ("app.py", "preview_file", 17)
    assert r["patched_sites"] == [{"path": "app.py", "function": "download_file", "status": "Already patched"}]


@not_built("Triage agent")
def test_E5_US2_triage_agent():
    pass


@pytest.mark.xfail(strict=True, reason="partly built: confidence is 'high' or 'review', not a score between 0 and 1, "
                                       "and there is no triage evidence yet (a score would be invented without data)")
def test_E5_US3_numeric_confidence_and_evidence(make_repo):
    f = run(make_repo(BEFORE, AFTER))["findings"][0]
    assert 0 <= f["confidence"] <= 1 and f["evidence"]


# ===== E6 Branches =====

def test_E6_US1_branch_pattern_finds_the_flaw_on_matching_branches(make_repo):
    repo = make_repo(BEFORE, AFTER)
    git(repo, "branch", "release/2.x", "release/1.x")
    r = run(repo, branches=["release/*"])
    on = sorted({f["ref"] for f in r["findings"] if f["type"] == "Other branch"})
    assert on == ["release/1.x", "release/2.x"]
    assert all(f["path"] and f["function"] and f["branch_has_fix"] is False
               for f in r["findings"] if f["type"] == "Other branch")


@not_built("backport matrix")
def test_E6_US2_backport_matrix():
    pass


# ===== E7 Bypass probing =====

@not_built("bypass probing with Hypothesis")
def test_E7_US1_property_based_probing():
    pass


@not_built("Bypass agent")
def test_E7_US2_bypass_agent():
    pass


@not_built("regression-test generator")
def test_E7_US3_regression_test_generator():
    pass


# ===== E8 Verdict and report =====

@pytest.mark.xfail(strict=True, reason="deviation: verdict 'Possible missed sites: review needed' exists for rules built from "
                                       "the project's own check (confidence 'review'). The story allows only four verdicts. "
                                       "Kept on purpose, because two hand-checked cases showed such findings are not "
                                       "confirmed. Decide with the supervisor and update Chapter 3 or the tool.")
def test_E8_US1_exactly_one_of_four_verdicts(make_repo):
    head = "import os\n\ndef _v(x):\n    if '..' in x:\n        raise ValueError(x)\n\n"
    f = "def {0}(base, name):\n{1}    return open(os.path.join(base, name))\n\n"
    r = run(make_repo(head + f.format("a", "") + f.format("b", ""),
                      head + f.format("a", "    _v(name)\n") + f.format("b", "")))
    assert r["verdict"].split(":")[0] in {"Fix incomplete", "No remaining sites found", "Unverified", "Out of scope"}


@pytest.mark.parametrize("case", ["incomplete", "none", "unverified", "out"])
def test_E8_US1_each_of_the_four_verdicts_is_reachable(make_repo, case):
    if case == "incomplete":
        r = run(make_repo(BEFORE, AFTER)); want = "Fix incomplete"
    elif case == "none":
        r = run(make_repo(BEFORE, FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + FIXED_VIEW.format("preview")))
        want = "No remaining sites found"
    elif case == "unverified":
        r = run(make_repo("def f(x):\n    return g(x)\n", "def f(x):\n    return g(x + 1)\n")); want = "Unverified"
    else:
        r = run(make_repo({"a.txt": "a\n"}, {"a.txt": "b\n"})); want = "Out of scope"
    assert r["verdict"].startswith(want)


@not_built("Reporter agent (plain-language explanation and suggested fix)")
def test_E8_US2_reporter_agent():
    pass


def test_E8_US3_report_is_exported_as_json_and_html(make_repo, tmp_path):
    repo = make_repo(BEFORE, AFTER)
    folder = write_report(run(repo), repo, str(tmp_path))
    data = json.loads((folder / "report.json").read_text())
    page = (folder / "report.html").read_text()
    assert data["findings"] and data["checks"] and data["spec"]
    assert "preview_file" in page and "Fix incomplete" in page and "survives_mutation" in page
    assert len(list(csv.DictReader(open(folder / "findings.csv")))) == len(data["findings"])


# ===== E9 CI integration =====

@not_built("GitHub Action for pull requests")
def test_E9_US1_github_action():
    pass


def test_E9_US2_sarif_has_one_result_per_finding(make_repo, tmp_path):
    repo = make_repo(BEFORE, AFTER)
    rep = run(repo, branches=["release/1.x"])
    sarif = to_sarif(rep)
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == len(rep["findings"]) > 1
    first = sarif["runs"][0]["results"][0]
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == rep["findings"][0]["line"]
    assert first["level"] in {"error", "warning", "note"}
    assert json.loads((write_report(rep, repo, str(tmp_path)) / "results.sarif").read_text()) == sarif
    # Not checked here: validation against the official SARIF schema (needs the schema file)


@not_built("pull request that adds the rule and a CI step")
def test_E9_US3_add_rule_to_ci():
    pass


# ===== E10 Dashboard =====

@not_built("dashboard (app.py is written but has never been run)")
def test_E10_US1_dashboard():
    pass


@not_built("false-positive feedback")
def test_E10_US2_false_positives():
    pass


@not_built("recurrence analytics")
def test_E10_US3_recurrence():
    pass


# ===== E11 Privacy and safety =====

def test_E11_US1_static_only_mode_uses_no_model_and_no_network(make_repo, monkeypatch):
    def refuse(*a, **k):
        pytest.fail("network used in static-only mode")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(llm, "ask", lambda *a, **k: pytest.fail("a language model was called"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-not-real-0000000000000000")      # a key being present changes nothing
    r = audit(make_repo(BEFORE, AFTER), "HEAD", use_llm=False)
    assert r["verdict"] == "Fix incomplete"


def test_E11_US2_secrets_are_redacted_before_a_prompt_and_every_model_call_is_logged(make_repo, tmp_path, monkeypatch):
    secret = "AKIAABCDEFGHIJKLMNOP"
    before = f"KEY = '{secret}'\ndef f(x):\n    return g(x)\n"
    repo = make_repo(before, before.replace("g(x)", "g(x + 1)"))
    prompts, log = [], tmp_path / "audit.log"
    reply = json.dumps({"spec": {}, "rule_yaml": "rules:\n- id: r\n  languages: [python]\n  severity: INFO\n  message: m\n  pattern: nothing_matches()\n"})
    monkeypatch.setattr(llm, "ask", lambda system, user, **k: prompts.append(user) or reply)
    monkeypatch.setattr(rulegen, "llm_available", lambda: True)
    monkeypatch.setenv("PS_AUDIT_LOG", str(log))
    rulegen.synthesize(repo, "HEAD", use_llm=True)
    assert prompts and all(secret not in p and "[REDACTED AWS KEY]" in p for p in prompts)
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    assert len(entries) == len(prompts) and all(e["secrets_redacted"] >= 1 and "code" not in e for e in entries)
    assert secret not in log.read_text()


def test_redaction_patterns():
    text, n = privacy.redact("password = 'hunter2hunter2'\nurl = 'postgres://u:pw@db/x'\nk = 'sk-" + "a" * 30 + "'")
    assert n == 3 and "hunter2" not in text and ":pw@" not in text and "sk-aaaa" not in text
    assert privacy.redact("x = 1\nname = 'alice'")[1] == 0


@not_built("sandboxed property tests and least-privilege agents")
def test_E11_US3_sandbox_and_least_privilege():
    pass
