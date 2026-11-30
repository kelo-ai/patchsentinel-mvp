"""Write one analysis to its own folder: reports/<repo>_<commit>_<date-time>/

    report.json    everything, machine readable
    report.md      the same result for a person to read
    report.html    the same result as a web page
    results.sarif  findings in SARIF 2.1.0, one result per finding
    rule.yml       the verified Semgrep rule (only if a rule passed)
    findings.csv   one row per finding, ranked
"""
import csv
import html
import json
import re
import time
from pathlib import Path

from .sarif import to_sarif


def folder_name(repo: str, commit: str, now: float | None = None) -> str:
    repo_name = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(repo).resolve().name) or "repo"
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    return f"{repo_name}_{commit[:7]}_{stamp}"


def _markdown(rep: dict, repo: str) -> str:
    L = [f"# PatchSentinel report", "", f"- Repository: {Path(repo).resolve().name}",
         f"- Fix commit: {rep['commit']}", f"- Verdict: **{rep['verdict']}**",
         f"- Detector: {rep['tier']}" + (f", confidence {rep['confidence']}" if rep["confidence"] else "")]
    if rep["spec"]:
        L.append(f"- Fix spec: {rep['spec'].get('cwe')} | {rep['spec'].get('guard')}")
    if rep["checks"]:
        L.append("- Checks: " + ", ".join(f"{k}={'PASS' if v else 'FAIL'}" for k, v in rep["checks"].items()))
    if rep["reason"]:
        L.append(f"- Reason: {rep['reason']}")
    L += ["", "## Findings", ""]
    if rep["findings"]:
        L += ["| # | Type | Location | Function | Near fix | Code kind | Code |", "| --- | --- | --- | --- | --- | --- | --- |"]
        for f in rep["findings"]:
            code = f["code"].replace("|", "\\|")
            L.append(f"| {f.get('rank', '')} | {f['type']} ({f['ref']}) | {f['path']}:{f['line']} | "
                     f"{f['function']} | {f['near']} | {f['kind']} | `{code}` |")
        if rep["confidence"] == "review":
            L += ["", "These are candidates for a person to check, not confirmed vulnerabilities."]
    else:
        L.append("None.")
    if rep["warnings"]:
        L += ["", "## Warnings", ""] + [f"- {w}" for w in rep["warnings"]]
    return "\n".join(L) + "\n"


def _html(rep: dict, repo: str) -> str:
    e = html.escape
    rows = "".join(
        f"<tr><td>{e(str(f.get('rank','')))}</td><td>{e(f['type'])} ({e(f['ref'])})</td><td>{e(f['path'])}:{f['line']}</td>"
        f"<td>{e(f['function'])}</td><td>{e(f['near'])}</td><td>{e(f['kind'])}</td><td><code>{e(f['code'])}</code></td></tr>"
        for f in rep["findings"]) or "<tr><td colspan=7>None</td></tr>"
    checks = "".join(f"<li>{e(k)}: {'PASS' if v else 'FAIL'}</li>" for k, v in rep["checks"].items())
    return (f"<!doctype html><meta charset=utf-8><title>PatchSentinel report</title>"
            f"<h1>PatchSentinel report</h1><p>Repository: {e(Path(repo).resolve().name)}<br>Fix commit: {e(rep['commit'])}"
            f"<br>Verdict: <b>{e(rep['verdict'])}</b><br>Detector: {e(rep['tier'])} {e(rep['confidence'])}</p>"
            f"<h2>Fix specification</h2><pre>{e(json.dumps(rep['spec'], indent=2))}</pre>"
            f"<h2>Detector checks</h2><ul>{checks}</ul><h2>Findings</h2>"
            f"<table border=1 cellpadding=4><tr><th>#<th>Type<th>Location<th>Function<th>Near fix<th>Kind<th>Code</tr>{rows}</table>")


def write_report(rep: dict, repo: str, base: str = "reports", now: float | None = None,
                 meta: dict | None = None) -> Path:
    """Create a new folder for this analysis and return its path. Never overwrites an earlier one.

    `meta` (detector mode, the branches asked for) is stored so the dashboard can show how the audit was run.
    """
    rep["meta"] = {"repo": Path(repo).resolve().name,
                   "created": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)), **(meta or {})}
    root = Path(base) / folder_name(repo, rep["commit"], now)
    n = 1
    while root.exists():                       # two runs in the same second
        n += 1
        root = root.with_name(folder_name(repo, rep["commit"], now) + f"-{n}")
    root.mkdir(parents=True)
    (root / "report.json").write_text(json.dumps(rep, indent=2))
    (root / "report.md").write_text(_markdown(rep, repo))
    (root / "report.html").write_text(_html(rep, repo))
    (root / "results.sarif").write_text(json.dumps(to_sarif(rep), indent=2))
    if rep.get("rule_yaml"):
        (root / "rule.yml").write_text(rep["rule_yaml"])
    with open(root / "findings.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["rank", "type", "ref", "path", "line", "function", "near", "kind", "confidence", "code"])
        for x in rep["findings"]:
            w.writerow([x.get("rank"), x["type"], x["ref"], x["path"], x["line"], x["function"],
                        x["near"], x["kind"], x["confidence"], x["code"]])
    return root
