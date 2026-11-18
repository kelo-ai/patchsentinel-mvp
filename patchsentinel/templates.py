"""Tier 1: build fix specifications and Semgrep rules from the code change alone (no LLM).

Recognised fix shapes
  parameterise    cur.execute(f"...{x}")          -> cur.execute("... ?", (x,))
  replace-api     yaml.load(x)                    -> yaml.safe_load(x)  or  Loader=SafeLoader
                  pickle.loads(x), os.system(x)   -> removed from the function
  shell-removed   subprocess.run(cmd, shell=True) -> subprocess.run([...])
  add-sanitiser   os.path.join(base, name)        -> safe_join(base, name), secure_filename(),
                                                     os.path.basename(), shlex.quote()

Every rule built here is only a candidate. rulegen.verify() decides whether it is used.
"""
import ast
import re

import yaml

from . import pycode

# ---------- where untrusted input comes from ----------

_ROUTE_PARAM = {"patterns": [  # Flask / FastAPI: parameters of a routed function
    {"pattern-inside": "@$APP.$METHOD(...)\ndef $FUNC(..., $PARAM, ...):\n    ...\n"},
    {"metavariable-regex": {"metavariable": "$METHOD",
                            "regex": "^(route|get|post|put|delete|patch)$"}},
    {"focus-metavariable": "$PARAM"}]}

SOURCES: list = [{"pattern": p} for p in [
    # Flask (also matches when `request` is imported under its own name)
    "flask.request.$ATTR.get(...)", "flask.request.$ATTR[...]", "flask.request.get_json(...)",
    "flask.request.get_data(...)", "flask.request.data", "flask.request.json",
    "request.$ATTR.get(...)", "request.$ATTR[...]", "request.get_json(...)",
    "request.data", "request.json", "request.body",
    # Django: any request object
    "$REQ.GET.get(...)", "$REQ.POST.get(...)", "$REQ.GET[...]", "$REQ.POST[...]",
]] + [_ROUTE_PARAM]

# ---------- dangerous calls, by weakness type ----------
# key: call name used to recognise the sink in the fixed function; value: Semgrep sink patterns

_SQL_SINK = {"patterns": [{"pattern": "$CUR.$EXEC($Q, ...)"},
                          {"metavariable-regex": {"metavariable": "$EXEC",
                                                  "regex": "^(execute|executemany|executescript)$"}},
                          {"focus-metavariable": "$Q"}]}
_SHELL_SINK = {"patterns": [{"pattern": "subprocess.$F($C, ..., shell=True, ...)"},
                            {"focus-metavariable": "$C"}]}

SINKS: dict[str, dict[str, list]] = {
    "CWE-22": {
        "send_file": ["send_file($P, ...)", "flask.send_file($P, ...)"],
        "send_from_directory": ["send_from_directory($D, $P, ...)",
                                "flask.send_from_directory($D, $P, ...)"],
        "open": ["open($P, ...)"],
        "os.remove": ["os.remove($P)"],
        "os.unlink": ["os.unlink($P)"],
        "shutil.rmtree": ["shutil.rmtree($P, ...)"],
        "FileResponse": ["FileResponse($P, ...)"],
    },
    "CWE-78": {
        "os.system": ["os.system($C)"],
        "os.popen": ["os.popen($C, ...)"],
        "subprocess": [_SHELL_SINK],
    },
    "CWE-89": {"execute": [_SQL_SINK]},
}

# ---------- functions whose arrival marks a fix ----------

SANITISERS = {  # fully qualified name -> weakness it protects against
    "werkzeug.utils.safe_join": "CWE-22", "werkzeug.security.safe_join": "CWE-22",
    "flask.safe_join": "CWE-22", "flask.helpers.safe_join": "CWE-22",
    "django.utils._os.safe_join": "CWE-22",
    "werkzeug.utils.secure_filename": "CWE-22",
    "os.path.basename": "CWE-22",
    "shlex.quote": "CWE-78", "pipes.quote": "CWE-78",
}
# Names clear enough to trust even when the import cannot be resolved.
# `quote` and `escape` are deliberately absent: urllib.parse.quote and re.escape are not fixes.
SANITISER_SHORT_NAMES = {"safe_join": "CWE-22", "secure_filename": "CWE-22"}

_SAFE_LOADERS = ("SafeLoader", "CSafeLoader", "BaseLoader")
_YAML_RULE = {"patterns": [{"pattern-either": [{"pattern": "yaml.load(...)"},
                                               {"pattern": "yaml.unsafe_load(...)"}]}] + [
    {"pattern-not": p} for ld in _SAFE_LOADERS for p in (
        f"yaml.load(..., Loader=yaml.{ld}, ...)", f"yaml.load(..., Loader={ld}, ...)",
        f"yaml.load($X, yaml.{ld})", f"yaml.load($X, {ld})")]}

UNSAFE_APIS = {  # call removed by the fix -> (weakness, search rule body or None for a taint rule)
    "yaml.load": ("CWE-502", _YAML_RULE),
    "yaml.unsafe_load": ("CWE-502", _YAML_RULE),
    "pickle.loads": ("CWE-502", {"pattern": "pickle.loads(...)"}),
    "pickle.load": ("CWE-502", {"pattern": "pickle.load(...)"}),
    "os.system": ("CWE-78", None),
    "os.popen": ("CWE-78", None),
}


# ---------- reading the fix ----------

def _sink_keys(cwe: str, called: dict[str, str]) -> list[str]:
    """Catalogue sinks for `cwe` that the fixed function actually calls."""
    def hit(key):
        return any(q == key or q.endswith("." + key) or q.startswith(key + ".") or w == key
                   for q, w in called.items())
    return [k for k in SINKS.get(cwe, {}) if hit(k)]


def _is_safe_loader(call: ast.Call) -> bool:
    args = [kw.value for kw in call.keywords if kw.arg == "Loader"] + call.args[1:2]
    return any(pycode.dotted(a).split(".")[-1] in _SAFE_LOADERS for a in args)


def _call_facts(fn: ast.AST, aliases: dict[str, str]) -> dict:
    """Facts about one function that a fix can change without adding or removing a call."""
    f = {"sql_built": False, "sql_param": False, "yaml_unsafe": False, "yaml_safe": False,
         "shell_true": False}
    for n in ast.walk(fn):
        if not isinstance(n, ast.Call):
            continue
        name = pycode.qualify(pycode.dotted(n.func), aliases)
        if name.split(".")[-1] in ("execute", "executemany") and n.args:
            q = n.args[0]
            built = isinstance(q, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(q, ast.Call) and isinstance(q.func, ast.Attribute) and q.func.attr == "format")
            f["sql_built"] |= built
            f["sql_param"] |= (not built) and len(n.args) >= 2
        if name == "yaml.load":
            f["yaml_safe" if _is_safe_loader(n) else "yaml_unsafe"] = True
        if name.startswith("subprocess."):
            f["shell_true"] |= any(kw.arg == "shell" and isinstance(kw.value, ast.Constant)
                                   and kw.value.value is True for kw in n.keywords)
    return f


def _spec(cwe, shape, guard, sink, invariant, **extra) -> dict:
    return {"cwe": cwe, "shape": shape, "source": "untrusted request input", "sink": sink,
            "guard": guard, "invariant": invariant, **extra}


def analyse_fix(before: dict[str, str], after: dict[str, str]) -> list[dict]:
    """Fix specifications read from the code change, most specific first. [] if none recognised."""
    specs: list[dict] = []
    guards: list[dict] = []

    def add(spec):
        if not any(s["shape"] == spec["shape"] and s["cwe"] == spec["cwe"]
                   and s.get("removed") == spec.get("removed")
                   and s.get("sanitiser") == spec.get("sanitiser") for s in specs):
            specs.append(spec)

    for path in before:
        fb, fa = pycode.functions(before[path]), pycode.functions(after.get(path, ""))
        ab, aa = pycode.import_aliases(before[path]), pycode.import_aliases(after.get(path, ""))
        for name, node in fb.items():
            if name not in fa or ast.dump(fa[name]) == ast.dump(node):
                continue
            cb, ca = pycode.calls(node, ab), pycode.calls(fa[name], aa)
            xb, xa = _call_facts(node, ab), _call_facts(fa[name], aa)

            if xb["sql_built"] and not xa["sql_built"] and xa["sql_param"]:
                add(_spec("CWE-89", "parameterise", "query uses bound parameters",
                          "cursor.execute(query)", "user input never builds the SQL text itself",
                          sinks_seen=["execute"]))

            if xb["yaml_unsafe"] and not xa["yaml_unsafe"] and (xa["yaml_safe"] or "yaml.load" not in ca):
                add(_spec("CWE-502", "replace-api", "yaml.load() made safe (safe_load or a safe Loader)",
                          "yaml.load()", "no data is loaded with an unsafe YAML loader",
                          removed="yaml.load"))
            for gone in sorted(set(cb) - set(ca)):
                if gone in UNSAFE_APIS and gone != "yaml.load":
                    cwe = UNSAFE_APIS[gone][0]
                    add(_spec(cwe, "replace-api", f"{gone}() no longer called", f"{gone}()",
                              f"no untrusted data reaches {gone}()", removed=gone,
                              sinks_seen=_sink_keys(cwe, cb)))

            if xb["shell_true"] and not xa["shell_true"]:
                add(_spec("CWE-78", "shell-removed", "subprocess no longer runs through a shell",
                          "subprocess.*(..., shell=True)", "user input never reaches a shell command",
                          sinks_seen=["subprocess"]))

            for q in sorted(set(ca) - set(cb)):
                cwe = SANITISERS.get(q) or SANITISER_SHORT_NAMES.get(q.split(".")[-1])
                if cwe:
                    add(_spec(cwe, "add-sanitiser", f"{ca[q]}() applied before the dangerous call",
                              ", ".join(k + "()" for k in SINKS[cwe]),
                              f"every dangerous call reached from user input passes through {ca[q]}()",
                              sanitiser=q, written=ca[q], sinks_seen=_sink_keys(cwe, cb)))

            if "test" not in path.lower():           # last resort: the project's own new check
                for g in _guard_specs(node, fa[name], cb, ca):
                    if not any(s.get("guard_call") == g["guard_call"]
                               and s.get("guard_sinks") == g["guard_sinks"] for s in specs):
                        guards.append(g)
    return specs + [g for g in guards if g not in specs]


# ---------- fix-derived guards: the project's own protection ----------
# Most real fixes do not add a well-known library function. They add the project's own
# check (`_validate_path_component(x)`, `self._safe_join(...)`). These helpers read the
# guard and the calls it protects straight from the fix.

_NOT_A_GUARD = {"len", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "print",
                "isinstance", "getattr", "hasattr", "setattr", "repr", "any", "all", "map", "filter",
                "enumerate", "range", "sorted", "zip", "type", "super", "format", "min", "max",
                "sum", "iter", "next", "open", "join", "append", "extend", "get", "items", "keys",
                "values", "copy", "update", "debug", "info", "warning", "error", "exception",
                "log", "lower", "upper", "strip", "split", "replace", "encode", "decode"}
_NOT_A_SINK = _NOT_A_GUARD - {"open", "join", "format"}


def _names_in(node) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} - {"self", "cls"}


def _plain(written: str, banned: set[str]) -> bool:
    """A call name that could be a guard or a sink: not a builtin, a logger or a constructor."""
    last = written.split(".")[-1]
    return bool(last) and last not in banned and not last[0].isupper() and "log" not in written.lower()


def _locals(fn: ast.AST) -> set[str]:
    """Parameters and assigned names of one function."""
    a = fn.args
    params = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + [x.arg for x in (a.vararg, a.kwarg) if x]
    stored = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    return (set(params) | stored) - {"self", "cls"}


def _params(fn: ast.AST) -> list[str]:
    a = fn.args
    return [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs if x.arg not in ("self", "cls")]


def _pattern_name(written: str, local: set[str] = frozenset()) -> str:
    """Call name as a Semgrep pattern. A local variable in front (`query.order_by`) becomes
    a metavariable, so the rule does not depend on what the variable is called."""
    head, _, rest = written.partition(".")
    if rest and head == "self":
        return "$SELF." + rest
    if rest and head in local:
        return "$R." + rest
    return written


def _args(call: ast.Call) -> list:
    return list(call.args) + [k.value for k in call.keywords]


# Words that mark a call as a check and not an action. Used only for checks the fix did
# not add: the fix's own new call is always treated as the guard.
_CHECK_WORD = re.compile(r"valid|check|verif|ensure|sanit|safe|secure|allow|permit|authori|"
                         r"^is_|match|relative_to|startswith|assert|require")


def _rejects(body: list) -> bool:
    """Does this branch refuse the request (raise or abort)?"""
    for stmt in body:
        for n in ast.walk(stmt):
            if isinstance(n, ast.Raise) or (isinstance(n, ast.Call) and pycode.dotted(n.func).split(".")[-1] == "abort"):
                return True
    return False


def _check_calls(fn: ast.AST) -> list[ast.Call]:
    """Every call in a function that acts as a check, in source order.

      validate(x)                       a statement whose name says it checks
      if not allowed(x): raise ...      a condition whose branch refuses the request
      assert is_safe(x)                 an assertion
    """
    found = []
    for n in ast.walk(fn):
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call):
            name = pycode.dotted(n.value.func)
            if name and _CHECK_WORD.search(name.split(".")[-1].lower()):
                found.append(n.value)
        elif isinstance(n, (ast.If, ast.Assert)):
            refuses = isinstance(n, ast.Assert) or _rejects(n.body) or _rejects(n.orelse)
            for c in ast.walk(n.test):
                if isinstance(c, ast.Call):
                    name = pycode.dotted(c.func)
                    if name and (refuses or _CHECK_WORD.search(name.split(".")[-1].lower())):
                        found.append(c)
    found = [c for c in found if _plain(pycode.dotted(c.func), _NOT_A_GUARD)]
    return sorted(found, key=lambda c: (c.lineno, c.col_offset))


def _checked_names(call: ast.Call, local: set[str]) -> set[str]:
    """Names a check call protects: its arguments, and the object it is called on."""
    names = set()
    for a in _args(call):
        names |= _names_in(a)
    head = pycode.dotted(call.func).partition(".")[0]
    if head in local:
        names.add(head)
    return names


def _spread(fn: ast.AST, names: set[str], from_line: int = 0) -> set[str]:
    """Follow simple assignments: p = join(base, x) makes p carry x."""
    names = set(names)
    for _ in range(3):
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and n.lineno >= from_line and _names_in(n.value) & names:
                for t in n.targets:
                    names |= {e.id for e in ast.walk(t) if isinstance(e, ast.Name)} - {"self", "cls"}
    return names


def _guard_specs(before_fn: ast.AST, after_fn: ast.AST, cb: dict, ca: dict) -> list[dict]:
    """One specification per new call that guards a value the function already used.

    The specification records everything the rule needs to know about the fixed function:
      guard_sinks     calls the guarded value reaches after the guard (not every call in sight)
      other_checks    the other checks in the function, so their values are not flagged
      trusted_params  parameters that reach the same calls with no check at all after the
                      fix (a base folder, a connection): the fix shows they are not the danger
    """
    specs = []
    local = _locals(after_fn) | _locals(before_fn)
    before_calls = {pycode.dotted(n.func) for n in ast.walk(before_fn) if isinstance(n, ast.Call)}
    after_calls = [n for n in ast.walk(after_fn) if isinstance(n, ast.Call) and pycode.dotted(n.func)]
    checks = _check_calls(after_fn)
    check_names = {pycode.dotted(c.func) for c in checks}

    for written in sorted({ca[q] for q in set(ca) - set(cb)}):
        if not _plain(written, _NOT_A_GUARD):
            continue
        guard_nodes = [n for n in after_calls if pycode.dotted(n.func) == written]
        if not guard_nodes:
            continue
        guarded = set()
        for g in guard_nodes:
            guarded |= _checked_names(g, local)
        guarded &= _names_in(before_fn)
        if not guarded:
            continue
        first = min(g.lineno for g in guard_nodes)
        inside_guard = {id(x) for g in guard_nodes for x in ast.walk(g) if isinstance(x, ast.Call)}
        tainted = _spread(after_fn, guarded, first)

        def usable(name):
            return (name != written and name in before_calls and name not in check_names
                    and _plain(name, _NOT_A_SINK))

        sinks, sink_nodes = [], []
        for n in sorted(after_calls, key=lambda c: (c.lineno, c.col_offset)):
            name = pycode.dotted(n.func)
            if id(n) in inside_guard or not usable(name):
                continue
            wraps = any(id(x) in inside_guard for a in _args(n) for x in ast.walk(a))
            uses = n.lineno >= first and any(_names_in(a) & tainted for a in _args(n))
            if wraps or uses:
                sink_nodes.append(n)
                if name not in sinks:
                    sinks.append(name)
        if not sinks:                                # the guard replaced the dangerous call
            gone = before_calls - {pycode.dotted(n.func) for n in after_calls}
            for n in ast.walk(before_fn):
                if isinstance(n, ast.Call) and pycode.dotted(n.func) in gone:
                    name = pycode.dotted(n.func)
                    if (any(_names_in(a) & _spread(before_fn, guarded) for a in _args(n))
                            and _plain(name, _NOT_A_SINK) and name not in sinks):
                        sinks.append(name)
        if not sinks:
            continue
        sinks = sinks[:6]

        others = [c for c in checks if pycode.dotted(c.func) != written]
        protected = set(guarded)
        for c in others:
            protected |= _checked_names(c, local)
        trusted = []
        for p in _params(after_fn):
            derived = _spread(after_fn, {p})
            reaches = any(_names_in(a) & derived for n in sink_nodes for a in _args(n))
            if reaches and not derived & _spread(after_fn, protected):
                trusted.append(p)

        other_names = list(dict.fromkeys(pycode.dotted(c.func) for c in others))[:8]
        specs.append(_spec("fix-derived", "add-guard", f"{written}() added by the fix",
                           ", ".join(s + "()" for s in sinks),
                           f"a value reaches {sinks[0]}() only after passing through {written}()",
                           guard_call=written, guard_sinks=sinks, other_checks=other_names,
                           trusted_params=trusted,
                           sink_patterns=[_pattern_name(s, local) for s in sinks],
                           check_patterns=[(_pattern_name(c, local), c.partition(".")[0] in local)
                                           for c in [written] + other_names]))
    return specs


_PARAM_SOURCE = {"patterns": [   # any function parameter except self / cls
    {"pattern-inside": "def $FUNC(..., $PARAM, ...):\n    ...\n"},
    {"focus-metavariable": "$PARAM"},
    {"metavariable-regex": {"metavariable": "$PARAM", "regex": "^(?!self$|cls$).*"}}]}


def _param_source(trusted: list[str]) -> dict:
    skip = "|".join(["self", "cls"] + [re.escape(t) for t in trusted])
    return {"patterns": _PARAM_SOURCE["patterns"][:2]
            + [{"metavariable-regex": {"metavariable": "$PARAM", "regex": f"^(?!({skip})$).*"}}]}


def _side_effect(pattern: str) -> dict:
    return {"patterns": [{"pattern": pattern}, {"focus-metavariable": "$X"}], "by-side-effect": True}


def _guard_rule(spec: dict) -> str:
    # One side-effect sanitiser per check covers both styles: `check(x)` as a statement and
    # `use(check(x))` as a wrapper. Adding a plain `check(...)` sanitiser next to it
    # cancels the side effect in Semgrep 1.185, so it is deliberately left out.
    sanitisers = []
    for pattern, on_local in spec["check_patterns"]:
        sanitisers.append(_side_effect(f"{pattern}(..., $X, ...)"))
        if on_local:                                 # x.relative_to(base): the check is on x itself
            sanitisers.append(_side_effect("$X." + pattern.partition(".")[2] + "(...)"))
    # Only the arguments of a dangerous call count. `query.order_by(col)` must not be
    # flagged because `query` itself came from a parameter.
    sinks = [{"patterns": [{"pattern-either": [{"pattern": f"{s}(..., $ARG, ...)"},
                                               {"pattern": f"{s}(..., $KW=$ARG, ...)"}]},
                           {"focus-metavariable": "$ARG"}]} for s in spec["sink_patterns"]]
    rule = {"id": "ps-guard-" + spec["guard_call"].split(".")[-1].strip("_").lower() + "-param",
            "mode": "taint", "languages": ["python"], "severity": "WARNING",
            "message": f"A value reaches {spec['sink']} without passing through {spec['guard_call']}(), "
                       "the check this project's fix added",
            "pattern-sources": [_param_source(spec.get("trusted_params", []))] + SOURCES,
            "pattern-sanitizers": sanitisers, "pattern-sinks": sinks}
    return yaml.safe_dump({"rules": [rule]}, sort_keys=False, width=200)


def confidence(rule_id: str) -> str:
    """'high' for a catalogue rule with web-request sources, 'review' for parameter-flow rules."""
    return "review" if rule_id.endswith("-param") else "high"


# ---------- writing candidate rules ----------

def _patterns(cwe: str, keys: list[str]) -> list:
    out = []
    for k in keys:
        for p in SINKS[cwe][k]:
            out.append({"pattern": p} if isinstance(p, str) else p)
    return out


def _taint_rule(rule_id: str, msg: str, sinks: list, sanitisers: list[str], params: bool = False) -> str:
    rule = {"id": rule_id, "mode": "taint", "languages": ["python"],
            "severity": "WARNING" if params else "ERROR", "message": msg,
            "pattern-sources": ([_PARAM_SOURCE] if params else []) + SOURCES, "pattern-sinks": sinks}
    if sanitisers:
        rule["pattern-sanitizers"] = [{"pattern": f"{s}(...)"} for s in sanitisers]
    return yaml.safe_dump({"rules": [rule]}, sort_keys=False, width=200)


def candidate_rules(spec: dict) -> list[str]:
    """Rules to try for one specification, in order.

    The whole sink catalogue comes first: a missed site often uses a sibling call (the fix is
    on os.system, the missed site uses os.popen). If that rule fails verification, for
    example because it still fires inside the fixed function, the rule limited to the
    sinks the fix itself touched is tried.
    """
    cwe, shape = spec["cwe"], spec["shape"]
    if shape == "add-guard":
        return [_guard_rule(spec)]
    if shape == "replace-api" and UNSAFE_APIS[spec["removed"]][1]:
        body = UNSAFE_APIS[spec["removed"]][1]      # the unsafe call itself is the finding
        return [yaml.safe_dump({"rules": [{"id": f"ps-{cwe.lower()}-{spec['removed'].replace('.', '-')}",
                                           "languages": ["python"], "severity": "ERROR",
                                           "message": f"Unsafe {spec['removed']}() ({cwe})", **body}]},
                               sort_keys=False, width=200)]

    sanitisers = sorted({spec["sanitiser"], spec["written"]}) if shape == "add-sanitiser" else []
    what = {"CWE-22": "a file path", "CWE-78": "a shell command", "CWE-89": "an SQL query"}[cwe]
    msg = f"User input reaches {what}" + (f" without {spec['written']}()" if sanitisers else "") + f" ({cwe})"

    seen, everything = spec.get("sinks_seen") or [], list(SINKS[cwe])
    out = []
    for label, keys in (("all-sinks", everything), ("fix-sinks", seen)):
        if keys and (label == "all-sinks" or keys != everything):
            out.append(_taint_rule(f"ps-{cwe.lower()}-{shape}-{label}", msg, _patterns(cwe, keys), sanitisers))
    # Real code often receives the value as a function parameter, far from the web request.
    # These variants treat any parameter as possible input. They are noisier, so their
    # findings are reported as "review", not as confirmed missed sites.
    for label, keys in (("fix-sinks", seen), ("all-sinks", everything)):
        if keys and (label == "fix-sinks" or keys != seen):
            out.append(_taint_rule(f"ps-{cwe.lower()}-{shape}-{label}-param", msg + " [parameter flow]",
                                   _patterns(cwe, keys), sanitisers, params=True))
    return out
