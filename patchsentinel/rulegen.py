"""Build a detector from a security fix and accept it only if the fix proves it right.

Tier 1  rule-based templates (templates.py)  - free, offline, deterministic
Tier 2  LLM agent (llm.py)                    - only if Tier 1 fails and an LLM is configured

Whichever tier wrote a rule, verify() decides whether it is used.
"""
import ast
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import yaml

from . import gitutil, llm, privacy, pycode, templates

SYSTEM = """You are a security engineer. You receive a Python security fix (a git diff).
1. Describe what the fix protects as a fix specification.
2. Write ONE Semgrep rule (taint mode, languages: [python]) that detects the vulnerable
   pattern the fix removed. It MUST match the code before the fix and MUST NOT match the
   code after the fix. Use pattern-sources / pattern-sinks / pattern-sanitizers so the
   rule generalises to other functions, not just the patched lines.
Reply with JSON only:
{"spec": {"cwe": "...", "source": "...", "sink": "...", "guard": "...", "invariant": "..."},
 "rule_yaml": "rules:\\n- id: ...\\n  mode: taint\\n ..."}"""


class SemgrepError(RuntimeError):
    """Semgrep could not be run at all."""


# ---------- running Semgrep ----------

_RULE_ERROR = re.compile(r"rule|config|pattern|schema", re.I)


def run_semgrep(rule_yaml: str, target: Path, scan_everything: bool = True, timeout: int = 900) -> dict:
    """Run one rule over a folder. Returns {"hits", "rule_errors", "warnings"}.

    Semgrep skips tests/, vendor/ and similar folders by default. A missed site can sit in
    exactly those places, so for folders we own (temporary copies) an ignore file that
    only excludes .git/ is written first. Pass scan_everything=False for a user's folder.
    """
    target = Path(target)
    if scan_everything:
        (target / ".semgrepignore").write_text(".git/\n")
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
        f.write(rule_yaml)
        rule_path = f.name
    try:
        proc = subprocess.run(["semgrep", "--config", rule_path, "--json", "--quiet", "--metrics=off",
                               "--disable-version-check", str(target)],
                              capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        raise SemgrepError("Semgrep is not installed or not on PATH. Install it with: pip install semgrep") from e
    except subprocess.TimeoutExpired as e:
        raise SemgrepError(f"Semgrep did not finish within {timeout} seconds on {target}") from e
    finally:
        os.unlink(rule_path)

    try:
        out = json.loads(proc.stdout or "")
    except json.JSONDecodeError:
        return {"hits": [], "warnings": [],
                "rule_errors": [(proc.stderr or "Semgrep produced no output").strip()[-600:]]}

    rule_errors, warnings = [], []
    for e in out.get("errors", []):
        kind = str(e.get("type", ""))
        text = (e.get("message") or e.get("long_msg") or e.get("short_msg") or kind).strip()[:400]
        if proc.returncode == 7 or _RULE_ERROR.search(kind):     # 7 = invalid rule file
            rule_errors.append(text or kind)
        else:
            warnings.append(f"{e.get('path', '')}: {text}".strip(": "))

    hits, sources, seen = [], {}, set()
    for r in out.get("results", []):
        fp, line = Path(r["path"]), r["start"]["line"]
        if (fp, line) in seen:                      # one line matching two sinks is one finding
            continue
        seen.add((fp, line))
        if fp not in sources:
            sources[fp] = fp.read_text(errors="ignore")
        lines = sources[fp].splitlines()
        hits.append({"path": fp.relative_to(target).as_posix(), "line": line,
                     "function": pycode.enclosing_function(sources[fp], line),
                     "code": lines[line - 1].strip() if line <= len(lines) else ""})
    hits.sort(key=lambda h: (h["path"], h["line"]))
    return {"hits": hits, "rule_errors": rule_errors, "warnings": warnings}


def _write(files: dict[str, str], root: Path) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


# ---------- which functions did the fix touch? ----------

def fix_scope(before: dict[str, str], after: dict[str, str]) -> dict:
    """Functions the fix touched, by file and qualified name.

    changed  present before and after, with different code
    before   changed + removed   -> where the rule must fire before the fix
    after    changed + added     -> where the rule must stay silent after the fix
    """
    scope = {"changed": {}, "before": {}, "after": {}}
    for f in sorted(set(before) | set(after)):
        fb, fa = pycode.functions(before.get(f, "")), pycode.functions(after.get(f, ""))
        changed = [n for n in fb if n in fa and ast.dump(fb[n]) != ast.dump(fa[n])]
        removed, added = [n for n in fb if n not in fa], [n for n in fa if n not in fb]
        if changed:
            scope["changed"][f] = changed
        if changed or removed:
            scope["before"][f] = changed + removed
        if changed or added:
            scope["after"][f] = changed + added
    return scope


def _regions(files: dict[str, str], names: dict[str, list[str]]) -> dict[str, list[tuple[int, int]]]:
    out = {}
    for f, fns in names.items():
        nodes = pycode.functions(files.get(f, ""))
        out[f] = [(nodes[n].lineno, nodes[n].end_lineno) for n in fns if n in nodes]
    return out


def _inside(hits: list[dict], regions: dict) -> list[dict]:
    return [h for h in hits if any(s <= h["line"] <= e for s, e in regions.get(h["path"], []))]


# ---------- mutation: same bug, different spelling ----------

class _Rename(ast.NodeTransformer):
    def __init__(self, local: set[str]):
        self.local = local

    def visit_Name(self, node):
        if node.id in self.local:
            node.id += "_mut"
        return node

    def visit_arg(self, node):
        if node.arg in self.local:
            node.arg += "_mut"
        return node


def _local_names(fn: ast.AST) -> set[str]:
    a = fn.args
    params = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + [x.arg for x in (a.vararg, a.kwarg) if x]
    stored = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    shared = {name for n in ast.walk(fn) if isinstance(n, (ast.Global, ast.Nonlocal)) for name in n.names}
    return (set(params) | stored) - shared


def mutate(files: dict[str, str], names: dict[str, list[str]]) -> dict[str, str]:
    """Rename every parameter and local variable inside the named functions."""
    out = dict(files)
    for f, fns in names.items():
        tree = pycode.parse(files.get(f, ""))
        if tree is None:
            continue
        nodes = pycode.functions_in(tree)
        for n in fns:
            if n in nodes:
                _Rename(_local_names(nodes[n])).visit(nodes[n])
        out[f] = ast.unparse(tree)
    return out


# ---------- verification: the fix is the oracle ----------

def verify(rule_yaml: str, before: dict[str, str], after: dict[str, str], scope: dict,
           guard: str = "") -> dict:
    """Accept a rule only if, inside the functions the fix touched, it

      - is a valid Semgrep rule
      - fires on the code before the fix
      - stays silent on the code after the fix
      - still fires before the fix once local variables are renamed
      - (optional, PS_CLEAN_CORPUS) stays silent on a folder of unrelated clean code

    Hits outside those functions are not failures: they are the candidate missed sites.
    `guard` names the check the fix added. A hit inside that check's own definition is the
    check doing its work, so it does not count against the rule.
    """
    mutated = mutate(before, scope["before"])
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for label, files in (("before", before), ("after", after), ("mutated", mutated)):
            _write(files, root / label)
        res = run_semgrep(rule_yaml, root)          # one Semgrep run covers all three versions

    by = {"before": [], "after": [], "mutated": []}
    for h in res["hits"]:
        label, _, rel = h["path"].partition("/")
        by[label].append({**h, "path": rel})
    hb = _inside(by["before"], _regions(before, scope["before"]))
    ha = [h for h in _inside(by["after"], _regions(after, scope["after"]))
          if not (guard and h["function"].split(".")[-1] == guard)]
    hm = _inside(by["mutated"], _regions(mutated, scope["before"]))

    checks = {"rule_valid": not res["rule_errors"], "matches_before_fix": bool(hb),
              "silent_after_fix": not ha, "survives_mutation": bool(hm)}
    reasons = []
    if res["rule_errors"]:
        reasons.append("Semgrep rejected the rule: " + res["rule_errors"][0])
    else:
        if not hb:
            reasons.append("the rule does not flag the code that the fix changed")
        if ha:
            reasons.append("the rule still flags the fixed code at "
                           + ", ".join(f"{h['path']}:{h['line']}" for h in ha[:3]))
        if hb and not hm:
            reasons.append("the rule stops working when local variables are renamed")

    corpus = os.getenv("PS_CLEAN_CORPUS")           # optional folder of unrelated clean projects
    if corpus and not res["rule_errors"]:
        noisy = run_semgrep(rule_yaml, Path(corpus), scan_everything=False)["hits"]
        checks["silent_on_clean_corpus"] = not noisy
        if noisy:
            reasons.append(f"the rule fires {len(noisy)} time(s) on the clean corpus")

    return {"passed": all(checks.values()), "checks": checks, "reason": "; ".join(reasons),
            "errors": res["rule_errors"], "hits_after": ha}


# ---------- tiered synthesis ----------

def llm_available() -> bool:
    return llm.BACKEND == "ollama" or bool(os.getenv("ANTHROPIC_API_KEY"))


def _rule_id(rule_yaml: str) -> str:
    try:
        return str(yaml.safe_load(rule_yaml)["rules"][0]["id"])
    except Exception:
        return "?"


def synthesize(repo: str, commit: str, rule_yaml: str | None = None,
               use_llm: bool = True, max_llm_tries: int = 3) -> dict:
    sha = gitutil.resolve(repo, commit)
    if len(gitutil.parents(repo, sha)) > 1:
        raise gitutil.GitError(f"{sha[:7]} is a merge commit. Pass the commit that contains the fix itself.")
    files = gitutil.changed_py_files(repo, sha)
    before = {f: gitutil.file_at(repo, f"{sha}^", f) for f in files}
    after = {f: gitutil.file_at(repo, sha, f) for f in files}
    scope = fix_scope(before, after)
    result = {"commit": sha, "files": files, "fixed_functions": scope["changed"], "spec": {},
              "tier": "none", "rule_yaml": "", "verified": False, "confidence": "", "checks": {},
              "attempts": 0, "tried": [], "reason": ""}

    if not scope["before"]:                         # nothing to verify a rule against
        unparsable = [f for f in files if (before[f] and pycode.parse(before[f]) is None)
                      or (after[f] and pycode.parse(after[f]) is None)]
        if not files:
            result["reason"] = "the commit changes no Python file"
        elif unparsable:
            result["reason"] = ("could not parse " + ", ".join(unparsable)
                                + " as Python 3 (it may be Python 2 code)")
        else:
            result["reason"] = "the commit changes no existing function (new file or module-level change)"
        return result

    def attempt(rule: str, tier: str, spec: dict) -> bool:
        v = verify(rule, before, after, scope, guard=(spec.get("guard_call") or "").split(".")[-1])
        result["tried"].append({"tier": tier, "rule_id": _rule_id(rule), "passed": v["passed"],
                                "checks": v["checks"], "reason": v["reason"]})
        result["attempts"] += 1
        result.update(checks=v["checks"], reason=v["reason"], spec=spec or result["spec"])
        if v["passed"]:
            result.update(verified=True, tier=tier, rule_yaml=rule, reason="",
                          confidence=templates.confidence(_rule_id(rule)) if tier == "rule-based" else "high")
        result["_last"] = v
        return v["passed"]

    if rule_yaml:                                            # hand-written rule supplied
        attempt(rule_yaml, "manual", {})
    else:
        specs = templates.analyse_fix(before, after)         # Tier 1: rule-based
        done = False
        for spec in specs:
            for cand in templates.candidate_rules(spec):
                if attempt(cand, "rule-based", spec):
                    done = True
                    break
            if done:
                break
        if not specs:
            result["reason"] = "the fix does not match any known fix shape"

        if not done and use_llm and llm_available():         # Tier 2: LLM fallback
            diff, redactions = privacy.redact(gitutil.commit_diff(repo, sha))
            feedback = ""
            for _ in range(max_llm_tries):
                prompt = f"Fix diff:\n{diff}\n{feedback}"
                privacy.log_llm_call(sha, llm.BACKEND, llm.MODEL, len(prompt), redactions)
                reply = llm.parse_json(llm.ask(SYSTEM, prompt))
                if attempt(reply["rule_yaml"], "llm", reply.get("spec", {})):
                    break
                last = result["_last"]
                feedback = (f"\nYour previous rule FAILED: {json.dumps(last['checks'])}\n"
                            f"Why: {last['reason']}\nErrors: {last['errors']}\n"
                            "Return corrected JSON.")

    result.pop("_last", None)
    return result