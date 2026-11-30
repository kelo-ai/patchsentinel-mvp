"""Use a verified rule to look for what a fix missed: other sites and other branches."""
import subprocess
import tempfile
from pathlib import Path

from . import gitutil, pycode, rulegen, similar

_TEST_DIRS = {"test", "tests", "testing"}
_VENDOR_DIRS = {"vendor", "vendored", "third_party", "thirdparty", "site-packages", "_vendor"}
_EXAMPLE_DIRS = {"example", "examples", "demo", "demos", "doc", "docs", "script", "scripts",
                 "sample", "samples", "benchmark", "benchmarks", "tools", "guides"}


def path_kind(path: str) -> str:
    """Where a finding sits, so test and vendored code can be told apart from the application."""
    parts = Path(path).parts
    name = parts[-1] if parts else ""
    if _VENDOR_DIRS & set(parts[:-1]):
        return "vendored code"
    if _TEST_DIRS & set(parts[:-1]) or name.startswith("test_") or name.endswith("_test.py"):
        return "test code"
    if _EXAMPLE_DIRS & set(parts[:-1]):
        return "example or script code"
    return "application code"


_NEAR = ["same class", "same file", "same folder", "same package", "elsewhere"]
_KIND = ["application code", "vendored code", "example or script code", "test code"]


def proximity(path: str, fixed_files: list[str], function: str = "",
              fixed_functions: dict[str, list[str]] | None = None) -> str:
    """How close a finding is to the code the fix changed. Closer findings are likelier to matter.

    same class     a method of a class the fix changed
    same file      another function in a file the fix changed
    same folder    a file next to one the fix changed
    same package   shares the top-level folder with a file the fix changed
    elsewhere      anything else
    """
    owner = function.rpartition(".")[0]
    if owner and any(f.rpartition(".")[0] == owner for f in (fixed_functions or {}).get(path, [])):
        return "same class"
    if path in fixed_files:
        return "same file"
    if Path(path).parent in {Path(f).parent for f in fixed_files}:
        return "same folder"
    top = Path(path).parts[0] if len(Path(path).parts) > 1 else None
    if top and any(len(Path(f).parts) > 1 and Path(f).parts[0] == top for f in fixed_files):
        return "same package"
    return "elsewhere"


def rank_key(f: dict) -> tuple:
    """Sort order of findings: this commit first, then nearest to the fix, then by kind of code."""
    return (f["type"] != "Missed site", _NEAR.index(f["near"]), _KIND.index(f["kind"]),
            f["ref"], f["path"], f["line"])


def _is_guard_itself(hit: dict, spec: dict) -> bool:
    """A parameter-flow rule also fires inside the guard's own definition. That is not a finding."""
    guard = (spec.get("guard_call") or spec.get("written") or "").split(".")[-1]
    return bool(guard) and hit["function"].split(".")[-1] == guard


def scan_ref(repo: str, ref: str, rule_yaml: str) -> tuple[list[dict], list[str]]:
    """Run the rule over the whole repository as it was at `ref`."""
    with tempfile.TemporaryDirectory() as tmp:
        root = gitutil.snapshot(repo, ref, Path(tmp))
        res = rulegen.run_semgrep(rule_yaml, root)
        for h in res["hits"]:
            h["context"] = _context(Path(root), h["path"], h["line"])
    return res["hits"], res["warnings"] + res["rule_errors"]


def _context(root: Path, path: str, line: int, radius: int = 4) -> list[dict]:
    """The lines around a finding, so a report can show the code without the repository."""
    try:
        lines = (root / path).read_text(errors="replace").splitlines()
    except OSError:
        return []
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    return [{"line": n, "text": lines[n - 1]} for n in range(lo, hi + 1)]


def _has_commit(repo: str, sha: str, branch_sha: str) -> bool:
    return subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", sha, branch_sha],
                          capture_output=True).returncode == 0


def _before_after(repo: str, sha: str, files: list[str]) -> tuple[dict, dict]:
    return ({f: gitutil.file_at(repo, f"{sha}^", f) for f in files},
            {f: gitutil.file_at(repo, sha, f) for f in files})


def _changed_functions(before: dict, after: dict, names: dict[str, list[str]]) -> list[dict]:
    """Each function the fix changed, with its code before and after (E1-US1)."""
    import ast
    out = []
    for path, fns in sorted(names.items()):
        fb, fa = pycode.functions(before.get(path, "")), pycode.functions(after.get(path, ""))
        for n in fns:
            out.append({"path": path, "function": n,
                        "before": ast.get_source_segment(before[path], fb[n]) or "",
                        "after": ast.get_source_segment(after[path], fa[n]) or ""})
    return out


def _out_of_scope(reason: str) -> bool:
    """Not Python 3 code at all: nothing this tool can analyse (Chapter 1, scope boundaries)."""
    return reason.startswith("the commit changes no Python file") or reason.startswith("could not parse")


STAGES = ["Read the fix commit", "Build and verify a detector", "Search for missed sites",
          "Check other branches", "Write the report"]


def audit(repo: str, commit: str, branches: list[str] | None = None,
          rule_yaml: str | None = None, use_llm: bool = True, progress=None,
          check_sites: bool = True, check_branches: bool = True, max_llm_tries: int = 3) -> dict:
    """progress(stage_number, stage_name) is called as each of the five stages starts (UI1, UI2)."""
    def step(n: int) -> None:
        if progress:
            progress(n, STAGES[n - 1])

    step(1)
    step(2)
    syn = rulegen.synthesize(repo, commit, rule_yaml=rule_yaml, use_llm=use_llm, max_llm_tries=max_llm_tries)
    sha, findings, warnings = syn["commit"], [], []
    branch_status = []
    before_files, after_files = _before_after(repo, sha, syn["files"])
    changed = _changed_functions(before_files, after_files, syn["fixed_functions"])

    if syn["verified"]:
        # 1. Missed sites: the verified rule still fires somewhere in the fixed snapshot
        def keep(hits):
            return [dict(h, kind=path_kind(h["path"]), near=proximity(h["path"], syn["files"], h["function"], syn["fixed_functions"]),
                         confidence=syn["confidence"])
                    for h in hits if not _is_guard_itself(h, syn["spec"])]

        step(3)
        if check_sites:
            hits, warn = scan_ref(repo, sha, syn["rule_yaml"])
            warnings += warn
            for h in keep(hits):
                findings.append({"type": "Missed site", "ref": sha[:7], **h})

        # 2. Other branches: the pattern survives where the fix never landed
        step(4)
        for br in (dict.fromkeys(gitutil.expand_branches(repo, branches or [])) if check_branches else []):
            try:
                br_sha = gitutil.resolve(repo, br)
            except gitutil.GitError:
                warnings.append(f"branch '{br}' was not found and was skipped")
                branch_status.append({"branch": br, "status": "Unverified", "note": "branch not found"})
                continue
            if br_sha == sha:
                branch_status.append({"branch": br, "status": "Fixed", "note": "same commit as the fix"})
                continue                            # same commit as the fix: already scanned
            hits, warn = scan_ref(repo, br_sha, syn["rule_yaml"])
            warnings += [f"{br}: {w}" for w in warn]
            has_fix = _has_commit(repo, sha, br_sha)
            kept = keep(hits)
            for h in kept:
                findings.append({"type": "Other branch", "ref": br, "branch_has_fix": has_fix, **h})
            if kept:
                status, note = "Missing", f"{len(kept)} unguarded site(s)" + (" (fix commit is present)" if has_fix else "")
            elif has_fix:
                status, note = "Fixed", "fix commit is present, no site matches"
            else:
                status, note = "Not present", "the vulnerable pattern is not on this branch"
            branch_status.append({"branch": br, "status": status, "note": note})

        findings.sort(key=rank_key)
        for i, f in enumerate(findings, 1):
            f["rank"] = i

    suggestions = []
    if not syn["verified"] and syn["fixed_functions"] is not None:
        scope = rulegen.fix_scope(*_before_after(repo, sha, syn["files"]))
        if scope["before"]:                             # a Python 3 function was changed: look for lookalikes
            before, _ = _before_after(repo, sha, syn["files"])
            with tempfile.TemporaryDirectory() as tmp:
                suggestions = similar.suggest(before, scope["before"], gitutil.snapshot(repo, sha, Path(tmp)))

    if not syn["verified"] and _out_of_scope(syn["reason"]):
        verdict = "Out of scope: " + syn["reason"]
    elif not syn["verified"]:
        verdict = "Unverified: no rule passed the fix-as-oracle checks"
    elif findings and syn["confidence"] == "review":
        # parameter-flow rule: these are candidates for a person to check, not confirmed gaps
        verdict = "Possible missed sites: review needed"
    elif findings:
        verdict = "Fix incomplete"
    else:
        verdict = "No remaining sites found"
    if not syn["verified"]:                     # no detector, so no branch can be judged
        branch_status = [{"branch": b, "status": "Unverified", "note": "no verified detector"}
                         for b in dict.fromkeys(gitutil.expand_branches(repo, branches or []))] if check_branches else []
    step(5)
    return {"verdict": verdict, **syn, "findings": findings, "suggestions": suggestions,
            "branch_status": branch_status,
            "changed_functions": changed,
            "patched_sites": [{"path": c["path"], "function": c["function"], "status": "Already patched"}
                              for c in changed] if syn["verified"] else [], "warnings": list(dict.fromkeys(warnings))}
