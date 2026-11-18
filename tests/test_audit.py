"""End to end: Git repository with a fix -> static analysis -> Semgrep rule -> verification -> scan.

No LLM is used anywhere in these tests (use_llm=False).
"""
import subprocess

import pytest

from conftest import git, sites, write
from patchsentinel.gitutil import GitError
from patchsentinel.scan import audit, path_kind

INCOMPLETE, COMPLETE = "Fix incomplete", "No remaining sites found"

FLASK = "import os\nfrom flask import Flask, request, send_file\napp = Flask(__name__)\nBASE = '/srv/files'\n"
VIEW = """
@app.route("/{0}")
def {0}_file():
    name = request.args.get("name")
    path = os.path.join(BASE, name)
    return send_file(path)
"""
FIXED_VIEW = VIEW.replace("os.path.join(BASE, name)", "safe_join(BASE, name)")
SAFE_IMPORT = "from werkzeug.utils import safe_join\n"


def run(repo, **kw):
    return audit(repo, "HEAD", use_llm=False, **kw)


# ---------- the four weakness types ----------

def test_path_traversal_fix_that_misses_a_route(make_repo):
    before = FLASK + VIEW.format("download") + VIEW.format("preview")
    after = FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + VIEW.format("preview")
    r = run(make_repo(before, after), branches=["release/1.x"])
    assert r["verdict"] == INCOMPLETE and r["tier"] == "rule-based"
    assert r["spec"]["cwe"] == "CWE-22" and all(r["checks"].values())
    assert r["fixed_functions"] == {"app.py": ["download_file"]}
    assert sites(r) == ["preview_file"]
    assert sites(r, "Other branch") == ["download_file", "preview_file"]
    assert all(f["branch_has_fix"] is False for f in r["findings"] if f["type"] == "Other branch")


def test_sql_injection_fix_that_misses_a_query(make_repo):
    head = "import sqlite3\nfrom flask import request\ncur = sqlite3.connect('a.db').cursor()\n"
    user_bad = "def get_user():\n    uid = request.args.get('id')\n    cur.execute(f'SELECT * FROM u WHERE id = {uid}')\n"
    user_ok = "def get_user():\n    uid = request.args.get('id')\n    cur.execute('SELECT * FROM u WHERE id = ?', (uid,))\n"
    search = "def search():\n    q = request.args.get('q')\n    cur.execute(\"SELECT * FROM u WHERE n LIKE '%\" + q + \"%'\")\n"
    r = run(make_repo(head + user_bad + search, head + user_ok + search))
    assert r["verdict"] == INCOMPLETE and r["spec"]["cwe"] == "CWE-89" and sites(r) == ["search"]


def test_command_injection_fix_that_misses_a_call(make_repo):
    head = "import os\nfrom flask import request\n"
    thumb = "def thumb():\n    f = request.args.get('file')\n    os.system('convert ' + {} + ' out.png')\n"
    info = "def info():\n    f = request.args.get('file')\n    os.system('identify ' + f)\n"
    r = run(make_repo(head + thumb.format("f") + info,
                      head + "import shlex\n" + thumb.format("shlex.quote(f)") + info))
    assert r["verdict"] == INCOMPLETE and r["spec"]["cwe"] == "CWE-78" and sites(r) == ["info"]


def test_unsafe_yaml_fix_that_misses_a_loader(make_repo):
    head = "import yaml\nfrom flask import request\n"
    imp = "def import_config():\n    return str(yaml.{}(request.data))\n"
    plugin = "def load_plugin(text):\n    return yaml.load(text)\n"
    r = run(make_repo(head + imp.format("load") + plugin, head + imp.format("safe_load") + plugin))
    assert r["verdict"] == INCOMPLETE and r["spec"]["cwe"] == "CWE-502" and sites(r) == ["load_plugin"]


# ---------- other fix shapes the static tier recognises ----------

def test_shell_true_removed(make_repo):
    head = "import subprocess\nfrom flask import request\n"
    a = "def ping():\n    h = request.args.get('h')\n    {}\n"
    b = "def trace():\n    h = request.args.get('h')\n    subprocess.call('traceroute ' + h, shell=True)\n"
    r = run(make_repo(head + a.format("subprocess.run('ping ' + h, shell=True)") + b,
                      head + a.format("subprocess.run(['ping', h])") + b))
    assert r["verdict"] == INCOMPLETE and r["spec"]["shape"] == "shell-removed" and sites(r) == ["trace"]


def test_yaml_safe_loader_keyword(make_repo):
    head = "import yaml\n"
    a, b = "def a(d):\n    return yaml.load(d{})\n", "def b(d):\n    return yaml.load(d)\n"
    r = run(make_repo(head + a.format("") + b, head + a.format(", Loader=yaml.SafeLoader") + b))
    assert r["verdict"] == INCOMPLETE and sites(r) == ["b"]


def test_sanitiser_imported_under_another_name(make_repo):
    head = "import os\nfrom flask import request\n"
    a = "def a():\n    f = request.args.get('f')\n    os.system('ls ' + {})\n"
    b = "def b():\n    f = request.args.get('f')\n    os.popen('du ' + f)\n"
    r = run(make_repo(head + a.format("f") + b, head + "from shlex import quote as q\n" + a.format("q(f)") + b))
    assert r["verdict"] == INCOMPLETE and sites(r) == ["b"]


# ---------- correct "nothing found" and "cannot tell" answers ----------

def test_complete_fix_reports_no_remaining_sites(make_repo):
    before = FLASK + VIEW.format("download") + VIEW.format("preview")
    after = FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + FIXED_VIEW.format("preview")
    r = run(make_repo(before, after))
    assert r["verdict"] == COMPLETE and r["findings"] == [] and r["verified"]


def test_custom_check_is_reported_unverified_not_guessed(make_repo):
    before = FLASK + VIEW.format("download") + VIEW.format("preview")
    guarded = VIEW.format("download").replace(
        "    path =", "    if '..' in name:\n        return 'bad', 400\n    path =")
    r = run(make_repo(before, FLASK + guarded + VIEW.format("preview")))
    assert r["verdict"].startswith("Unverified") and r["findings"] == [] and r["tier"] == "none"
    assert r["rule_yaml"] == "" and "known fix shape" in r["reason"]


def test_url_quoting_is_never_a_high_confidence_shell_fix(make_repo):
    # urllib.parse.quote is not a shell sanitiser, so the catalogue must not accept it.
    # It may still be picked up as a fix-derived guard, but only at "review" confidence.
    head = "import os\nfrom flask import request\n"
    a = "def a():\n    f = request.args.get('f')\n    os.system('ls ' + {})\n"
    b = "def b():\n    f = request.args.get('f')\n    os.system('du ' + f)\n"
    r = run(make_repo(head + a.format("f") + b, head + "from urllib.parse import quote\n" + a.format("quote(f)") + b))
    assert r["spec"]["shape"] == "add-guard" and r["confidence"] == "review"
    assert r["verdict"] == "Possible missed sites: review needed" and sites(r) == ["b"]


def test_project_specific_validator_finds_the_unguarded_sibling(make_repo):
    head = "import os\n\ndef _validate_id(x):\n    if '/' in x or '..' in x:\n        raise ValueError(x)\n\nclass Store:\n"
    m = "    def {0}(self, item_id):\n{1}        return open(os.path.join(self.root, item_id))\n"
    before = head + m.format("read", "") + m.format("delete", "") + "    def root_file(self):\n        return open(os.path.join(self.root, 'index'))\n"
    after = before.replace(m.format("read", ""), m.format("read", "        _validate_id(item_id)\n"))
    r = run(make_repo(before, after))
    assert r["tier"] == "rule-based" and r["confidence"] == "review"
    assert r["spec"]["guard_call"] == "_validate_id" and all(r["checks"].values())
    assert r["verdict"] == "Possible missed sites: review needed"
    assert sites(r) == ["Store.delete"]            # read is guarded; root_file takes no outside value


# ---------- where missed sites hide ----------

def test_missed_sites_in_test_and_vendor_folders_are_found_and_labelled(make_repo):
    before = FLASK + VIEW.format("download")
    files = {"app.py": before, "tests/test_views.py": before, "vendor/lib/views.py": before}
    fixed = dict(files, **{"app.py": FLASK + SAFE_IMPORT + FIXED_VIEW.format("download")})
    r = run(make_repo(files, fixed))
    assert r["verdict"] == INCOMPLETE
    assert {(f["path"], f["kind"]) for f in r["findings"]} == {
        ("tests/test_views.py", "test code"), ("vendor/lib/views.py", "vendored code")}


def test_same_method_name_in_two_classes(make_repo):
    head = "import os\nfrom flask import request, send_file\nfrom werkzeug.utils import safe_join\n"
    cls = "class {0}:\n    def get(self):\n        n = request.args.get('n')\n        return send_file({1})\n"
    r = run(make_repo(head + cls.format("A", "os.path.join('/s', n)") + cls.format("B", "os.path.join('/s', n)"),
                      head + cls.format("A", "safe_join('/s', n)") + cls.format("B", "os.path.join('/s', n)")))
    assert r["fixed_functions"] == {"app.py": ["A.get"]}
    assert r["verdict"] == INCOMPLETE and sites(r) == ["B.get"]


def test_route_parameter_is_a_source(make_repo):
    head = "import os\nfrom flask import Flask, send_file\napp = Flask(__name__)\n"
    view = "@app.route('/{0}/<name>')\ndef {0}(name):\n    return send_file({1})\n"
    r = run(make_repo(head + view.format("a", "os.path.join('/s', name)") + view.format("b", "os.path.join('/s', name)"),
                      head + SAFE_IMPORT + view.format("a", "safe_join('/s', name)")
                      + view.format("b", "os.path.join('/s', name)")))
    assert r["verdict"] == INCOMPLETE and sites(r) == ["b"]


def test_fastapi_style_async_route(make_repo):
    head = "import os\nfrom fastapi import FastAPI\nfrom fastapi.responses import FileResponse\napp = FastAPI()\n"
    view = "@app.get('/{0}')\nasync def {0}(name: str):\n    return FileResponse({1})\n"
    r = run(make_repo(head + view.format("a", "os.path.join('/s', name)") + view.format("b", "os.path.join('/s', name)"),
                      head + view.format("a", "os.path.join('/s', os.path.basename(name))")
                      + view.format("b", "os.path.join('/s', name)")))
    assert r["verdict"] == INCOMPLETE and sites(r) == ["b"]


def test_django_style_request(make_repo):
    head = "import os\nfrom django.http import FileResponse\n"
    view = "def {0}(request):\n    name = request.GET.get('name')\n    return FileResponse(open({1}, 'rb'))\n"
    r = run(make_repo(head + view.format("a", "'/s/' + name") + view.format("b", "'/s/' + name"),
                      head + view.format("a", "'/s/' + os.path.basename(name)") + view.format("b", "'/s/' + name")))
    assert r["verdict"] == INCOMPLETE and sites(r) == ["b"]


# ---------- branches ----------

def test_branch_that_already_has_the_fix_is_marked(make_repo):
    before = FLASK + VIEW.format("download") + VIEW.format("preview")
    repo = make_repo(before, FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + VIEW.format("preview"))
    fix = git(repo, "rev-parse", "HEAD").strip()
    write(repo, {"README.md": "later work\n"})
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "docs")
    git(repo, "branch", "next")
    r = audit(repo, fix, branches=["next", "release/1.x", "no-such-branch"], use_llm=False)
    by_branch = {f["ref"]: f["branch_has_fix"] for f in r["findings"] if f["type"] == "Other branch"}
    assert by_branch == {"next": True, "release/1.x": False}
    assert any("no-such-branch" in w for w in r["warnings"])


# ---------- inputs the tool must refuse or explain ----------

def test_commit_without_python_changes(make_repo):
    r = run(make_repo({"app.py": "x = 1\n", "README.md": "a\n"}, {"README.md": "b\n"}))
    assert r["verdict"].startswith("Out of scope") and "no Python file" in r["reason"]


def test_python2_code_is_explained(make_repo):
    r = run(make_repo('def f(x):\n    print "a", x\n', 'def f(x):\n    print "b", x\n'))
    assert r["verdict"].startswith("Out of scope") and "Python 3" in r["reason"]


def test_module_level_change_is_explained(make_repo):
    r = run(make_repo("DEBUG = True\n", "DEBUG = False\n"))
    assert r["verdict"].startswith("Unverified") and "no existing function" in r["reason"]


def test_unknown_commit_and_merge_commit_raise_clear_errors(make_repo):
    repo = make_repo("def f():\n    return 1\n", "def f():\n    return 2\n")
    with pytest.raises(GitError, match="not a commit"):
        audit(repo, "deadbeef", use_llm=False)
    write(repo, {"other.py": "y = 1\n"})
    git(repo, "checkout", "-q", "release/1.x")
    write(repo, {"side.py": "z = 1\n"})
    git(repo, "add", "-A"); git(repo, "commit", "-qm", "side")
    subprocess.run(["git", "-C", repo, "merge", "-q", "--no-ff", "main", "-m", "merge"], check=True,
                   capture_output=True)
    with pytest.raises(GitError, match="merge commit"):
        audit(repo, "HEAD", use_llm=False)


def test_hand_written_rule_goes_through_the_same_verification(make_repo):
    before = FLASK + VIEW.format("download") + VIEW.format("preview")
    repo = make_repo(before, FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + VIEW.format("preview"))
    too_broad = "rules:\n- id: broad\n  languages: [python]\n  severity: ERROR\n  message: m\n  pattern: send_file(...)\n"
    r = run(repo, rule_yaml=too_broad)
    assert r["verdict"].startswith("Unverified") and r["findings"] == []
    assert r["checks"]["silent_after_fix"] is False


def test_path_kind():
    assert path_kind("app/views.py") == "application code"
    assert path_kind("tests/test_views.py") == "test code" and path_kind("pkg/test_x.py") == "test code"
    assert path_kind("src/vendor/lib/x.py") == "vendored code"
    assert path_kind("demo/app/run.py") == "example or script code"
    assert path_kind("tests/demo/x.py") == "test code"


def test_rank_key_orders_by_closeness_then_kind():
    from patchsentinel.scan import rank_key
    def f(near, kind, type_="Missed site"):
        return {"type": type_, "near": near, "kind": kind, "ref": "abc", "path": "p.py", "line": 1}
    mixed = [f("same class", "application code", "Other branch"), f("elsewhere", "application code"),
             f("same package", "test code"), f("same package", "example or script code"),
             f("same file", "application code"), f("same class", "application code")]
    assert [(x["type"][0], x["near"], x["kind"].split()[0]) for x in sorted(mixed, key=rank_key)] == [
        ("M", "same class", "application"), ("M", "same file", "application"),
        ("M", "same package", "example"), ("M", "same package", "test"),
        ("M", "elsewhere", "application"), ("O", "same class", "application")]


def test_proximity_and_guard_definition_filter():
    from patchsentinel.scan import _is_guard_itself, proximity
    fixed = ["pkg/store/files.py"]
    assert proximity("pkg/store/files.py", fixed) == "same file"
    assert proximity("pkg/store/other.py", fixed) == "same folder"
    assert proximity("pkg/api/views.py", fixed) == "same package"
    assert proximity("scripts/tool.py", fixed) == "elsewhere"
    methods = {"pkg/store/files.py": ["Store.read"]}
    assert proximity("pkg/store/files.py", fixed, "Store.delete", methods) == "same class"
    assert proximity("pkg/store/files.py", fixed, "Cache.delete", methods) == "same file"
    assert proximity("pkg/store/other.py", fixed, "Store.delete", methods) == "same folder"
    spec = {"guard_call": "self._safe_join"}
    assert _is_guard_itself({"function": "Explorer._safe_join"}, spec)
    assert not _is_guard_itself({"function": "Explorer.preprocess"}, spec)
    assert not _is_guard_itself({"function": "anything"}, {})


def test_findings_are_ordered_nearest_first(make_repo):
    before = FLASK + VIEW.format("download") + VIEW.format("preview")
    files = {"app.py": before, "scripts/tool.py": FLASK + VIEW.format("export")}
    fixed = dict(files, **{"app.py": FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + VIEW.format("preview")})
    r = run(make_repo(files, fixed))
    assert [(f["function"], f["near"]) for f in r["findings"]] == [
        ("preview_file", "same file"), ("export_file", "elsewhere")]
    assert all(f["confidence"] == "high" for f in r["findings"])


# ---------- fix-derived rules that know the whole fixed function ----------

def test_function_with_an_older_check_still_gets_a_verified_rule(make_repo):
    head = ("import os\n\ndef _validate_exp(x):\n    if not x.isdigit():\n        raise ValueError(x)\n\n"
            "def _validate_trace(x):\n    if '/' in x:\n        raise ValueError(x)\n\nclass Store:\n")
    m = ("    def {0}(self, exp_id, trace_id):\n        _validate_exp(exp_id)\n{1}"
         "        d = os.path.join(self.root, exp_id)\n        return open(os.path.join(d, trace_id))\n")
    before = head + m.format("start", "") + m.format("end", "")
    after = head + m.format("start", "        _validate_trace(trace_id)\n") + m.format("end", "")
    r = run(make_repo(before, after))
    assert r["verified"] and r["spec"]["guard_call"] == "_validate_trace"
    assert r["spec"]["other_checks"] == ["_validate_exp"]
    assert sites(r) == ["Store.end"]


def test_unchecked_base_folder_parameter_does_not_block_the_rule(make_repo):
    head = "import os\n\ndef _validate(x):\n    if '..' in x:\n        raise ValueError(x)\n\n"
    f = "def {0}(base, name):\n{1}    return open(os.path.join(base, name))\n\n"
    before = head + f.format("read", "") + f.format("remove", "")
    after = head + f.format("read", "    _validate(name)\n") + f.format("remove", "")
    r = run(make_repo(before, after))
    assert r["verified"] and r["spec"]["trusted_params"] == ["base"]
    assert sites(r) == ["remove"]


def test_guard_wrapped_inside_a_method_call(make_repo):
    head = "class View:\n    def _get_attr(self, c):\n        return getattr(self.model, c)\n\n"
    m = "    def {0}(self, query, column):\n        query = query.filter_by(live=True)\n        return query.order_by({1})\n\n"
    before = head + m.format("page", "column") + m.format("export", "column")
    after = head + m.format("page", "self._get_attr(column)") + m.format("export", "column")
    r = run(make_repo(before, after))
    assert r["verified"] and r["spec"]["sink_patterns"] == ["$R.order_by"]
    assert sites(r) == ["View.export"]


def test_guard_written_as_a_condition_that_refuses(make_repo):
    head = "import re\nNAME = re.compile('[a-z]+')\n\n"
    f = "def {0}(name):\n{1}    return load_page(name)\n\n"
    check = "    if not NAME.fullmatch(name):\n        raise ValueError(name)\n"
    before = head + f.format("show", "") + f.format("edit", "")
    r = run(make_repo(before, head + f.format("show", check) + f.format("edit", "")))
    assert r["verified"] and r["spec"]["guard_call"] == "NAME.fullmatch"
    assert sites(r) == ["edit"]


def test_new_helper_that_holds_the_guard_is_not_counted_against_the_rule(make_repo):
    f = "def {0}(base, name):\n    return open(join(base, name))\n\n"
    helper = "def _resolve(base, name):\n    p = join(base, name)\n    if not p.startswith(base):\n        raise ValueError(name)\n    return p\n\n"
    before = "from os.path import join\n\n" + f.format("read", "") + f.format("write", "")
    after = ("from os.path import join\n\n" + helper
             + "def read(base, name):\n    return open(_resolve(base, name))\n\n" + f.format("write", ""))
    r = run(make_repo(before, after))
    assert r["verified"] and r["spec"]["guard_call"] == "_resolve"
    assert sites(r) == ["write"]


def test_findings_in_the_fixed_class_are_ranked_first(make_repo):
    head = "import os\n\ndef _validate_id(x):\n    if '/' in x:\n        raise ValueError(x)\n\n"
    m = "    def {0}(self, item_id):\n{1}        return open(os.path.join(self.root, item_id))\n"
    store = "class Store:\n" + m.format("read", "") + m.format("delete", "")
    other = "\nclass Cache:\n" + m.format("drop", "")
    files = {"pkg/store.py": head + store + other, "pkg/api/views.py": "import os\nclass V:\n" + m.format("get", ""),
             "demo/run.py": "import os\nclass D:\n" + m.format("show", "")}
    fixed = dict(files, **{"pkg/store.py": head + store.replace(m.format("read", ""),
                 m.format("read", "        _validate_id(item_id)\n")) + other})
    r = run(make_repo(files, fixed))
    assert [(f["rank"], f["function"], f["near"], f["kind"]) for f in r["findings"]] == [
        (1, "Store.delete", "same class", "application code"),
        (2, "Cache.drop", "same file", "application code"),
        (3, "V.get", "same package", "application code"),
        (4, "D.show", "elsewhere", "example or script code")]


# ---------- one folder per analysis ----------

def test_every_analysis_gets_its_own_report_folder(make_repo, tmp_path):
    import csv, json
    from patchsentinel.reportfiles import write_report
    before = FLASK + VIEW.format("download") + VIEW.format("preview")
    repo = make_repo(before, FLASK + SAFE_IMPORT + FIXED_VIEW.format("download") + VIEW.format("preview"))
    rep = run(repo)
    a, b = write_report(rep, repo, str(tmp_path / "reports")), write_report(rep, repo, str(tmp_path / "reports"))
    assert a != b and a.exists() and b.exists()                       # a rerun never overwrites
    assert sorted(p.name for p in a.iterdir()) == ["findings.csv", "report.html", "report.json", "report.md",
                                                      "results.sarif", "rule.yml"]
    assert a.name.startswith("repo1_" + rep["commit"][:7] + "_")
    assert json.loads((a / "report.json").read_text())["verdict"] == rep["verdict"]
    assert rep["verdict"] in (a / "report.md").read_text()
    rows = list(csv.DictReader(open(a / "findings.csv")))
    assert [r["function"] for r in rows] == ["preview_file"]


def test_unverified_analysis_has_no_rule_file(make_repo, tmp_path):
    from patchsentinel.reportfiles import write_report
    repo = make_repo("def f(x):\n    return x\n", "def f(x):\n    return x + 1\n")
    folder = write_report(run(repo), repo, str(tmp_path))
    assert not (folder / "rule.yml").exists() and (folder / "report.md").exists()