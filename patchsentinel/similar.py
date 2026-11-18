"""Similarity suggestions (feature F8): when no rule can be verified, list functions that look like
the patched one so a person can review them. Suggestions are never findings and are always
labelled unverified.

Similarity here is overlap of the calls two functions make (no ML): fast, offline, explainable.
"""
import ast
from pathlib import Path

from . import pycode

MIN_SHARED_CALLS, MIN_JACCARD = 2, 0.5


def _call_set(fn: ast.AST, aliases: dict) -> set[str]:
    return set(pycode.calls(fn, aliases))


def suggest(before: dict[str, str], fixed: dict[str, list[str]], tree_root: Path, limit: int = 10) -> list[dict]:
    """Functions in `tree_root` whose calls overlap with a function the fix changed."""
    targets = []
    for path, names in fixed.items():
        fns, aliases = pycode.functions(before.get(path, "")), pycode.import_aliases(before.get(path, ""))
        for n in names:
            if n in fns and len(_call_set(fns[n], aliases)) >= MIN_SHARED_CALLS:
                targets.append((path, n, _call_set(fns[n], aliases)))
    out = []
    for py in sorted(Path(tree_root).rglob("*.py")):
        rel = py.relative_to(tree_root).as_posix()
        src = py.read_text(errors="ignore")
        fns, aliases = pycode.functions(src), pycode.import_aliases(src)
        for name, node in fns.items():
            calls = _call_set(node, aliases)
            for tpath, tname, tcalls in targets:
                if (rel, name) == (tpath, tname):
                    continue
                shared = calls & tcalls
                union = calls | tcalls
                score = len(shared) / len(union) if union else 0
                if len(shared) >= MIN_SHARED_CALLS and score >= MIN_JACCARD:
                    out.append({"type": "Similar function (unverified)", "path": rel, "line": node.lineno,
                                "function": name, "similar_to": f"{tpath}:{tname}",
                                "shared_calls": sorted(shared), "score": round(score, 2)})
    out.sort(key=lambda s: (-s["score"], s["path"], s["line"]))
    return out[:limit]
