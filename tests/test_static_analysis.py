"""Fast tests (no Semgrep, no Git): reading Python code and recognising fix shapes."""
import yaml

from patchsentinel import pycode, templates


# ---------- pycode ----------

def test_functions_use_qualified_names():
    src = """
class A:
    def get(self): pass
class B:
    def get(self): pass
def outer():
    def inner(): pass
"""
    assert set(pycode.functions(src)) == {"A.get", "B.get", "outer", "outer.inner"}


def test_duplicate_function_names_stay_apart():
    src = "def f(): return 1\ndef f(): return 2\n"
    assert list(pycode.functions(src)) == ["f", "f#2"]


def test_invalid_python_gives_no_functions():
    assert pycode.functions('def f():\n    print "python 2"\n') == {}


def test_import_aliases_and_qualified_calls():
    src = "import os.path as p\nfrom shlex import quote as q\ndef f(x):\n    return p.basename(q(x))\n"
    aliases = pycode.import_aliases(src)
    assert aliases == {"p": "os.path", "q": "shlex.quote"}
    assert pycode.calls(pycode.functions(src)["f"], aliases) == {"os.path.basename": "p.basename",
                                                                 "shlex.quote": "q"}


def test_enclosing_function_picks_the_innermost():
    src = "class A:\n    def get(self):\n        def helper():\n            return 1\n        return helper()\n"
    assert pycode.enclosing_function(src, 4) == "A.get.helper"
    assert pycode.enclosing_function(src, 5) == "A.get"
    assert pycode.enclosing_function(src, 1) == ""


# ---------- fix-shape recognition ----------

def shapes(before, after):
    """Catalogue fix shapes only (the fix-derived guard shape is tested separately below)."""
    return [(s["cwe"], s["shape"]) for s in templates.analyse_fix({"a.py": before}, {"a.py": after})
            if s["shape"] != "add-guard"]


def guards(before, after):
    return [(s["guard_call"], s["guard_sinks"]) for s in templates.analyse_fix({"a.py": before}, {"a.py": after})
            if s["shape"] == "add-guard"]


def test_recognises_added_path_sanitiser():
    before = "import os\ndef f(n):\n    return send_file(os.path.join(B, n))\n"
    after = "from werkzeug.utils import safe_join\ndef f(n):\n    return send_file(safe_join(B, n))\n"
    assert shapes(before, after) == [("CWE-22", "add-sanitiser")]


def test_recognises_basename_and_secure_filename():
    before = "def f(n):\n    return open('/srv/' + n)\n"
    assert shapes(before, "import os\ndef f(n):\n    return open('/srv/' + os.path.basename(n))\n") == [
        ("CWE-22", "add-sanitiser")]
    assert shapes(before, "from werkzeug.utils import secure_filename\ndef f(n):\n"
                          "    return open('/srv/' + secure_filename(n))\n") == [("CWE-22", "add-sanitiser")]


def test_recognises_shell_quote_even_when_aliased():
    before = "import os\ndef f(x):\n    os.system('ls ' + x)\n"
    after = "import os\nfrom shlex import quote as q\ndef f(x):\n    os.system('ls ' + q(x))\n"
    assert shapes(before, after) == [("CWE-78", "add-sanitiser")]


def test_url_quote_and_regex_escape_are_not_security_fixes():
    before = "import os\ndef f(x):\n    os.system('ls ' + x)\n"
    assert shapes(before, "import os\nfrom urllib.parse import quote\ndef f(x):\n    os.system('ls ' + quote(x))\n") == []
    assert shapes(before, "import os, re\ndef f(x):\n    os.system('ls ' + re.escape(x))\n") == []


def test_recognises_parameterised_query():
    before = "def f(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id = {uid}')\n"
    after = "def f(cur, uid):\n    cur.execute('SELECT * FROM t WHERE id = ?', (uid,))\n"
    assert shapes(before, after) == [("CWE-89", "parameterise")]
    for built in ("'SELECT ' + uid", "'SELECT %s' % uid", "'SELECT {}'.format(uid)"):
        assert shapes(f"def f(cur, uid):\n    cur.execute({built})\n", after) == [("CWE-89", "parameterise")]


def test_recognises_yaml_fixes():
    before = "import yaml\ndef f(d):\n    return yaml.load(d)\n"
    assert shapes(before, "import yaml\ndef f(d):\n    return yaml.safe_load(d)\n") == [("CWE-502", "replace-api")]
    assert shapes(before, "import yaml\ndef f(d):\n    return yaml.load(d, Loader=yaml.SafeLoader)\n") == [
        ("CWE-502", "replace-api")]


def test_yaml_load_that_was_already_safe_is_not_a_fix():
    safe = "import yaml\ndef f(d):\n    return yaml.load(d, Loader=yaml.SafeLoader)\n"
    assert shapes(safe, safe.replace("return ", "x = 1\n    return ")) == []


def test_recognises_removed_pickle_and_shell():
    assert shapes("import pickle\ndef f(d):\n    return pickle.loads(d)\n",
                  "import json\ndef f(d):\n    return json.loads(d)\n") == [("CWE-502", "replace-api")]
    assert shapes("import os\ndef f(x):\n    os.system('ls ' + x)\n",
                  "import subprocess\ndef f(x):\n    subprocess.run(['ls', x])\n") == [("CWE-78", "replace-api")]
    assert shapes("import subprocess\ndef f(x):\n    subprocess.run('ls ' + x, shell=True)\n",
                  "import subprocess\ndef f(x):\n    subprocess.run(['ls', x])\n") == [("CWE-78", "shell-removed")]


def test_ordinary_refactor_is_not_a_fix():
    assert shapes("def f(a):\n    return a + 1\n", "def f(a):\n    b = a\n    return b + 1\n") == []


def test_sinks_seen_come_from_the_fixed_function():
    before = "import os\ndef f(n):\n    return send_file(os.path.join(B, n))\n"
    after = "from werkzeug.utils import safe_join\ndef f(n):\n    return send_file(safe_join(B, n))\n"
    spec = templates.analyse_fix({"a.py": before}, {"a.py": after})[0]
    assert spec["sinks_seen"] == ["send_file"]
    rules = [yaml.safe_load(r)["rules"][0] for r in templates.candidate_rules(spec)]
    assert [r["id"] for r in rules] == [
        "ps-cwe-22-add-sanitiser-all-sinks", "ps-cwe-22-add-sanitiser-fix-sinks",
        "ps-cwe-22-add-sanitiser-fix-sinks-param", "ps-cwe-22-add-sanitiser-all-sinks-param"]
    broad, narrow = rules[0], rules[1]
    assert len(narrow["pattern-sinks"]) < len(broad["pattern-sinks"])
    assert narrow["mode"] == "taint" and narrow["pattern-sources"] and narrow["pattern-sanitizers"]
    # web-request rules are high confidence; parameter-flow rules are for review only
    assert [templates.confidence(r["id"]) for r in rules] == ["high", "high", "review", "review"]


# ---------- fix-derived guards: the project's own check ----------

def test_project_specific_validator_becomes_a_guard():
    before = "import os\nclass Store:\n    def read(self, trace_id):\n        return open(os.path.join(self.root, trace_id))\n"
    after = before.replace("        return open", "        _validate_path_component(trace_id)\n        return open")
    assert guards(before, after) == [("_validate_path_component", ["open", "os.path.join"])]


def test_guard_follows_a_simple_assignment_to_the_sink():
    before = "import os\ndef read(root, name):\n    p = os.path.join(root, name)\n    return load_file(p)\n"
    after = before.replace("    p = ", "    check_name(name)\n    p = ")
    assert guards(before, after) == [("check_name", ["os.path.join", "load_file"])]


def test_builtins_loggers_and_exceptions_are_not_guards():
    before = "def f(x):\n    return run(x)\n"
    for added in ("print(x)", "logger.info(x)", "n = len(x)", "e = ValueError(x)", "y = str(x)"):
        assert guards(before, before.replace("    return", f"    {added}\n    return")) == []


def test_guard_rule_covers_wrapping_and_statement_style():
    before = "def read(self, name):\n    return fetch(name)\n"
    after = "def read(self, name):\n    self._check(name)\n    return fetch(name)\n"
    spec = [s for s in templates.analyse_fix({"a.py": before}, {"a.py": after}) if s["shape"] == "add-guard"][0]
    rule = yaml.safe_load(templates.candidate_rules(spec)[0])["rules"][0]
    assert rule["id"].endswith("-param") and templates.confidence(rule["id"]) == "review"
    (sink,) = rule["pattern-sinks"]                # only the arguments of fetch() count
    assert sink["patterns"][0]["pattern-either"][0] == {"pattern": "fetch(..., $ARG, ...)"}
    assert sink["patterns"][1] == {"focus-metavariable": "$ARG"}
    (sanitiser,) = rule["pattern-sanitizers"]
    assert sanitiser["by-side-effect"] is True
    assert sanitiser["patterns"][0] == {"pattern": "$SELF._check(..., $X, ...)"}


# ---------- fix-derived guards: everything the fixed function knows ----------

def guard_spec(before, after, guard=None):
    found = [s for s in templates.analyse_fix({"a.py": before}, {"a.py": after}) if s["shape"] == "add-guard"]
    return [s for s in found if guard in (None, s["guard_call"])][0]


def guard_rule(before, after, guard=None):
    return yaml.safe_load(templates.candidate_rules(guard_spec(before, after, guard))[0])["rules"][0]


def test_check_calls_finds_statements_conditions_and_asserts():
    fn = pycode.functions("""
def f(a, b, c, d):
    validate_name(a)
    if not allowed(b):
        raise ValueError(b)
    assert is_clean(c)
    if cache.has(d):
        return cache.get(d)
    shutil.rmtree(a)
    logger.info(b)
""")["f"]
    assert [pycode.dotted(c.func) for c in templates._check_calls(fn)] == ["validate_name", "allowed", "is_clean"]


def test_other_checks_in_the_function_are_recorded():
    before = ("def start(self, exp_id, trace_id):\n    _validate_experiment_id(exp_id)\n"
              "    d = make_dir(self.root, exp_id)\n    return write(d, trace_id)\n")
    after = before.replace("    d = ", "    _validate_trace_id(trace_id)\n    d = ")
    spec = guard_spec(before, after)
    assert spec["guard_call"] == "_validate_trace_id" and spec["other_checks"] == ["_validate_experiment_id"]
    patterns = [s["patterns"][0]["pattern"] for s in guard_rule(before, after)["pattern-sanitizers"]]
    assert patterns == ["_validate_trace_id(..., $X, ...)", "_validate_experiment_id(..., $X, ...)"]


def test_another_check_is_never_listed_as_a_dangerous_call():
    before = "def start(exp_id, trace_id):\n    _validate_experiment_id(exp_id)\n    return write(exp_id, trace_id)\n"
    after = before.replace("    return", "    _validate_trace_id(trace_id)\n    return")
    assert guard_spec(before, after)["guard_sinks"] == ["write"]


def test_only_calls_after_the_guard_that_use_the_guarded_value_are_sinks():
    before = ("def save(name, data):\n    audit(name)\n    stats(data)\n    return store(name, data)\n")
    after = before.replace("    stats", "    check_name(name)\n    stats")
    # audit() runs before the guard; stats() never sees the guarded value
    assert guard_spec(before, after)["guard_sinks"] == ["store"]


def test_wrapping_guard_takes_the_call_around_it_as_the_sink():
    before = "def q(query, col):\n    log_use(col)\n    return query.order_by(col)\n"
    after = before.replace("order_by(col)", "order_by(self._get_attr(col))")
    spec = guard_spec(before, after)
    assert spec["guard_sinks"] == ["query.order_by"]
    assert spec["sink_patterns"] == ["$R.order_by"]          # `query` is a local name


def test_parameter_that_stays_unchecked_is_trusted():
    before = "import os\ndef read(base, name):\n    return open(os.path.join(base, name))\n"
    after = before.replace("    return", "    _validate(name)\n    return")
    spec = guard_spec(before, after)
    assert spec["trusted_params"] == ["base"]
    source = guard_rule(before, after)["pattern-sources"][0]
    assert source["patterns"][2]["metavariable-regex"]["regex"] == "^(?!(self|cls|base)$).*"


def test_guarded_parameter_is_never_trusted():
    before = "def read(base, name):\n    return load(base, name)\n"
    after = before.replace("    return", "    _validate(base, name)\n    return")
    assert guard_spec(before, after)["trusted_params"] == []


def test_method_style_guard_protects_the_object_it_is_called_on():
    before = "def inside(path, root):\n    return read(path)\n"
    after = "def inside(path, root):\n    path.relative_to(root)\n    return read(path)\n"
    patterns = [s["patterns"][0]["pattern"] for s in guard_rule(before, after)["pattern-sanitizers"]]
    assert patterns == ["$R.relative_to(..., $X, ...)", "$X.relative_to(...)"]


def test_guard_that_replaces_the_dangerous_call():
    before = "import os\ndef read(self, name):\n    p = os.path.join(self.root, name)\n    return p\n"
    after = before.replace("os.path.join(self.root, name)", "self._safe_join(name)")
    assert guard_spec(before, after)["guard_sinks"] == ["os.path.join"]
