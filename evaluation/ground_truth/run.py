"""Run PatchSentinel (static tier, no model) on every labelled case and score it against the known answer.

    python evaluation/ground_truth/run.py                       # score all cases, write RESULTS.md and results.json
    python evaluation/ground_truth/run.py --only P01 C07        # only these cases
    python evaluation/ground_truth/run.py --materialise ~/gt    # also leave each repo on disk to open in the dashboard

Nothing here is tuned to the tool: the expected answers are in cases.py and were written first.
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
sys.path.insert(0, str(HERE))

from cases import CASES  # noqa: E402
from patchsentinel import store  # noqa: E402
from patchsentinel.scan import audit  # noqa: E402


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


def write(repo, files, clear=False):
    repo = Path(repo)
    if clear:
        for p in repo.iterdir():
            if p.name != ".git":
                p.unlink()
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)


def build(case, root: Path) -> tuple[str, str]:
    repo = root / case.id
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "gt@example.com")
    git(repo, "config", "user.name", "ground-truth")
    write(repo, case.before)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "initial")
    for name, how in case.branches.items():
        if how == "before-fix":
            git(repo, "branch", name)
        elif how == "unrelated":
            git(repo, "checkout", "-q", "-b", name)
            write(repo, {"other.py": "def hello():\n    return 1\n"}, clear=True)
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "unrelated code")
            git(repo, "checkout", "-q", "main")
    write(repo, case.after)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", f"Security fix ({case.title})")
    for name, how in case.branches.items():
        if how == "with-fix":
            git(repo, "branch", name)
    return str(repo), git(repo, "rev-parse", "--short", "HEAD")


def short(fn: str) -> str:
    return fn.split(".")[-1]


def score(case, rep) -> dict:
    kind = store.verdict_kind(rep["verdict"])
    ok_kinds = {case.expect, *case.accept}
    predicted = {(f["path"], short(f["function"])) for f in rep["findings"] if f["type"] == "Missed site"}
    missed, safe = set(case.missed), set(case.safe)
    status = {b["branch"]: b["status"] for b in rep["branch_status"]}
    return {"id": case.id, "cwe": case.cwe, "title": case.title, "expect": case.expect, "got": kind,
            "verdict": rep["verdict"], "verdict_ok": kind in ok_kinds,
            "tp": len(predicted & missed), "fn": len(missed - predicted), "false_alarm_on_safe": len(predicted & safe),
            "unexpected": len(predicted - missed - safe), "flagged": sorted(f"{p}:{f}" for p, f in predicted),
            "missed_expected": sorted(f"{p}:{f}" for p, f in missed), "safe_sites": sorted(f"{p}:{f}" for p, f in safe),
            "branch_ok": all(status.get(b) == s for b, s in case.branch_expect.items()) if case.branch_expect else None,
            "branch_got": status, "branch_expected": case.branch_expect,
            "tier": rep["tier"], "confidence": rep["confidence"], "reason": rep["reason"], "note": case.note,
            "dangerous_silence": case.expect == "incomplete" and kind in ("complete",)}


def table(rows, header):
    return "\n".join(["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + ["| " + " | ".join(map(str, r)) + " |" for r in rows])


def report_md(results, seconds) -> str:
    n = len(results)
    ok = sum(r["verdict_ok"] for r in results)
    tp, fn = sum(r["tp"] for r in results), sum(r["fn"] for r in results)
    fa, un = sum(r["false_alarm_on_safe"] for r in results), sum(r["unexpected"] for r in results)
    prec = tp / (tp + fa + un) if tp + fa + un else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    br = [r for r in results if r["branch_ok"] is not None]
    kinds = ["incomplete", "review", "complete", "unverified", "out-of-scope"]
    conf = Counter((r["expect"], r["got"]) for r in results)
    L = ["# Ground-truth results", "",
         f"Run: {time.strftime('%Y-%m-%d %H:%M')}. Static tier only, no model. {n} labelled cases, {seconds:.0f} s.", "",
         "The answers were written in `cases.py` before the tool ran. The cases were written by the project team, so this shows",
         "how the tool behaves on known situations. It is not a measure of accuracy on real software.", "",
         "## Summary", "",
         table([["Verdict correct", f"{ok} / {n}", f"{ok / n:.0%}"],
                ["Missed sites found (recall)", f"{tp} / {tp + fn}", f"{rec:.0%}"],
                ["Findings that were real (precision)", f"{tp} / {tp + fa + un}", f"{prec:.0%}"],
                ["False alarms on look-alike safe code", f"{fa}", ""],
                ["Findings at sites nobody labelled", f"{un}", ""],
                ["Branch status correct", f"{sum(r['branch_ok'] for r in br)} / {len(br)}", ""],
                ["Dangerous silence (incomplete fix reported complete)", f"{sum(r['dangerous_silence'] for r in results)}", ""]],
               ["Measure", "Result", ""]), "",
         "## Expected verdict against the tool's verdict", "",
         table([[e] + [conf.get((e, g), 0) for g in kinds] for e in kinds], ["expected \\ got"] + kinds), "",
         "## By weakness type", ""]
    by = defaultdict(list)
    for r in results:
        by[r["cwe"]].append(r)
    L.append(table([[k, len(v), sum(x["verdict_ok"] for x in v), sum(x["tp"] for x in v), sum(x["fn"] for x in v),
                     sum(x["false_alarm_on_safe"] + x["unexpected"] for x in v)] for k, v in sorted(by.items())],
                   ["Weakness", "Cases", "Verdict correct", "Sites found", "Sites missed", "Wrong findings"]))
    L += ["", "## Every case", "",
          table([[r["id"], r["cwe"], r["title"], r["expect"], r["got"], "yes" if r["verdict_ok"] else "**NO**",
                  ", ".join(r["flagged"]) or "-", ", ".join(r["missed_expected"]) or "-"] for r in results],
                ["Case", "CWE", "Situation", "Expected", "Got", "Right?", "Tool flagged", "Should flag"])]
    bad = [r for r in results if not r["verdict_ok"] or r["fn"] or r["false_alarm_on_safe"] or r["unexpected"] or r["branch_ok"] is False]
    L += ["", "## Where the tool was wrong", ""]
    if not bad:
        L.append("Nothing.")
    for r in bad:
        L += [f"### {r['id']}: {r['title']}", f"- Expected {r['expect']}, got **{r['verdict']}**.",
              f"- Should flag: {', '.join(r['missed_expected']) or 'nothing'}; flagged: {', '.join(r['flagged']) or 'nothing'}.",
              f"- Look-alike safe sites that were flagged: {r['false_alarm_on_safe']}."]
        if r["branch_ok"] is False:
            L.append(f"- Branches: expected {r['branch_expected']}, got {r['branch_got']}.")
        if r["reason"]:
            L.append(f"- Reason given by the tool: {r['reason']}")
        L.append("")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--materialise", help="folder to keep the repositories in (for the dashboard)")
    ap.add_argument("--out", default=str(HERE))
    a = ap.parse_args()
    cases = [c for c in CASES if not a.only or c.id in a.only]
    keep = Path(a.materialise).expanduser() if a.materialise else None
    t0, results = time.time(), []
    with tempfile.TemporaryDirectory() as tmp:
        root = keep or Path(tmp)
        root.mkdir(parents=True, exist_ok=True)
        guide = ["# Ground-truth repositories", "", "Open any of these in the dashboard (Audit a new fix, Local repository).", "",
                 "| Case | Folder | Commit | Branches to scan | Expected verdict | Should flag |", "|---|---|---|---|---|---|"]
        for c in cases:
            if (root / c.id).exists():
                import shutil
                shutil.rmtree(root / c.id)
            repo, sha = build(c, root)
            rep = audit(repo, sha, list(c.branches), use_llm=False)
            r = score(c, rep)
            results.append(r)
            guide.append(f"| {c.id} | {repo} | {sha} | {' '.join(c.branches) or '-'} | {c.expect} | "
                         f"{', '.join(r['missed_expected']) or 'nothing'} |")
            print(f"{c.id:4} expect={c.expect:12} got={r['got']:12} {'ok ' if r['verdict_ok'] else 'WRONG'} "
                  f"flagged={r['flagged']}", flush=True)
    out = Path(a.out)
    (out / "results.json").write_text(json.dumps(results, indent=2))
    (out / "RESULTS.md").write_text(report_md(results, time.time() - t0))
    if keep:
        (keep / "GUIDE.md").write_text("\n".join(guide) + "\n")
    ok = sum(r["verdict_ok"] for r in results)
    print(f"\n{ok}/{len(results)} verdicts correct. Wrote {out / 'RESULTS.md'}")


if __name__ == "__main__":
    main()
