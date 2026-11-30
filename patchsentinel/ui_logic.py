"""The logic behind the dashboard pages, kept apart from Streamlit so it can be tested directly.

    validate_audit_form   UI2  checks the fields before an audit starts
    backport_matrix       UI6  fixes x branches
    recurrence            UI7  audited fixes per weakness class
    suggested_change      UI4  how the fix changed the function, as a diff to copy to the missed site
    pr_comment            UI9  the pull-request review comment (preview only: nothing is posted)
    load_settings / save_settings   UI8
"""
import difflib
import json
import os
import re
import time
from pathlib import Path

from . import store
from .gitutil import GitError, parse_github_url

_HEX = re.compile(r"^[0-9a-fA-F]{7,40}$")
_BRANCH = re.compile(r"^[\w./*?\[\]-]+$")


# ---------- UI2: validation ----------

def validate_audit_form(source: str, url: str = "", path: str = "", commit: str = "", branches: str = "",
                        checks: dict | None = None) -> dict[str, str]:
    """Return {field: message} for every field that is wrong. An empty dict means the audit may start."""
    errors: dict[str, str] = {}
    if source == "github":
        try:
            parse_github_url(url)
            if "/pull/" in url:
                errors["url"] = "Pull-request URLs are not supported yet. Paste the URL of the fix commit."
        except GitError as e:
            errors["url"] = str(e)
    else:
        p = Path(path).expanduser()
        if not path.strip():
            errors["path"] = "Enter the path of a local git repository."
        elif not (p / ".git").exists() and not (p / "HEAD").exists():
            errors["path"] = f"'{path}' is not a git repository."
        c = commit.strip()
        if not c:
            errors["commit"] = "Enter the hash of the fix commit (7 to 40 hexadecimal characters)."
        elif not (_HEX.match(c) or c == "HEAD"):
            errors["commit"] = "A commit hash has 7 to 40 hexadecimal characters (or write HEAD)."
    for b in [x for x in re.split(r"[,\s]+", branches.strip()) if x]:
        if not _BRANCH.match(b):
            errors["branches"] = f"'{b}' is not a valid branch name or pattern. Example: release/*"
            break
    if checks is not None and not any(checks.values()):
        errors["checks"] = "Select at least one check."
    return errors


def split_branches(text: str) -> list[str]:
    return [b for b in re.split(r"[,\s]+", text.strip()) if b]


# ---------- UI4: finding detail ----------

def suggested_change(report: dict, finding: dict) -> dict:
    """The change the fix made, shown as a diff, so a person can apply the same change at the missed site.

    This is a reference, not a patch for the missed site: it is built from the fixed function only.
    """
    changed = report.get("changed_functions") or []
    if not changed:
        return {"function": "", "diff": ""}
    pick = next((c for c in changed if not c["path"].split("/")[-1].startswith("test_") and "/test" not in c["path"]),
                changed[0])
    diff = "\n".join(difflib.unified_diff(pick["before"].splitlines(), pick["after"].splitlines(),
                                          fromfile=f"{pick['path']} (before the fix)",
                                          tofile=f"{pick['path']} (after the fix)", lineterm="", n=2))
    return {"function": f"{pick['path']} {pick['function']}()", "diff": diff}


def evidence(report: dict, finding: dict) -> list[str]:
    """Plain statements a reviewer can check, built only from what the audit recorded."""
    out = []
    spec = report.get("spec") or {}
    if spec.get("cwe"):
        out.append(f"Weakness: {spec['cwe']}. The fix: {spec.get('guard', 'see fix specification')}.")
    out.append(f"The detector passed {sum(report.get('checks', {}).values())} of {len(report.get('checks', {}))} "
               f"fix-based checks (built by: {report.get('tier')}).")
    out.append(f"Location: {finding['near']} as the fix; the code is {finding['kind']}.")
    if finding.get("confidence") == "review":
        out.append("Confidence is 'review': the rule follows a function parameter, not a web request, "
                   "so a person must confirm the value is attacker-controlled.")
    else:
        out.append("Confidence is 'high': the rule follows a web-request input to the dangerous call.")
    if finding["type"] == "Other branch":
        out.append("Branch "
                   + (f"{finding['ref']} already contains the fix commit but this site is still unguarded."
                      if finding.get("branch_has_fix") else f"{finding['ref']} does not contain the fix commit."))
    return out


# ---------- UI6, UI7 ----------

def backport_matrix(base: Path | None = None) -> tuple[list[dict], list[str]]:
    """Rows: audited fixes that checked branches. Columns: the union of those branches."""
    rows, columns = [], []
    for r in store.list_reports(base):
        rep = store.load_report(r["path"])
        bs = rep.get("branch_status") or []
        if not bs:
            continue
        cells = {b["branch"]: b for b in bs}
        columns += [b for b in cells if b not in columns]
        rows.append({"fix": f"{r['repo']} {r['commit']}", "cwe": r["cwe"] or "-", "folder": r["folder"], "cells": cells})
    return rows, columns


def recurrence(base: Path | None = None, days: int | None = None) -> dict[str, int]:
    """Audited fixes per weakness class in the last `days` days (all time when None)."""
    out: dict[str, int] = {}
    cutoff = time.time() - days * 86400 if days else None
    for r in store.list_reports(base):
        if cutoff and r["created"]:
            try:
                if time.mktime(time.strptime(r["created"], "%Y-%m-%d %H:%M:%S")) < cutoff:
                    continue
            except ValueError:
                pass
        key = r["cwe"] or "Not classified"
        out[key] = out.get(key, 0) + 1
    return out


# ---------- UI9 ----------

def pr_comment(report: dict, report_url: str = "report.html") -> str:
    """The text PatchSentinel would post on a pull request. Posting to GitHub is not built."""
    v = report["verdict"]
    status = "failed" if v == "Fix incomplete" else "passed"
    L = [f"### PatchSentinel: {v}", "", f"Check status: **{status}**  |  fix commit `{report['commit'][:7]}`"]
    spec = report.get("spec") or {}
    if spec.get("cwe"):
        L.append(f"Weakness: {spec['cwe']} ({spec.get('guard', '')})")
    if report["findings"]:
        L += ["", f"{len(report['findings'])} site(s) still match the verified rule:", ""]
        for f in report["findings"][:10]:
            L.append(f"- `{f['path']}:{f['line']}` in `{f['function'] or 'module'}`: `{f['code'].strip()}`")
        if len(report["findings"]) > 10:
            L.append(f"- ... and {len(report['findings']) - 10} more")
        if report.get("confidence") == "review":
            L.append("\nThese are candidates for a person to check, not confirmed vulnerabilities.")
    elif report.get("verified"):
        L += ["", "No remaining site matches the verified rule."]
    else:
        L += ["", f"No verified detector could be built: {report.get('reason') or 'see the report'}."]
    L += ["", f"Full report: {report_url}"]
    return "\n".join(L)


# ---------- UI8 ----------

DEFAULT_SETTINGS = {"mode": "static", "max_attempts": 3, "audit_log": "", "reports": "reports"}


def settings_path() -> Path:
    return Path(os.getenv("PS_SETTINGS", "patchsentinel_settings.json"))


def load_settings() -> dict:
    try:
        return {**DEFAULT_SETTINGS, **json.loads(settings_path().read_text())}
    except (OSError, ValueError):
        return dict(DEFAULT_SETTINGS)


def validate_settings(s: dict) -> dict[str, str]:
    errors = {}
    if s.get("mode") not in ("static", "local", "api"):
        errors["mode"] = "Choose static, local or API."
    try:
        if int(s.get("max_attempts")) < 1:
            raise ValueError
    except (TypeError, ValueError):
        errors["max_attempts"] = "Enter a whole number of 1 or more."
    return errors


def save_settings(s: dict) -> None:
    settings_path().write_text(json.dumps({k: s[k] for k in DEFAULT_SETTINGS if k in s}, indent=2))
