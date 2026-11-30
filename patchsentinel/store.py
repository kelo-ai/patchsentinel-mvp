"""Read finished analyses back from their report folders, for the dashboard (UI3, UI4, UI6, UI7, UI8).

There is no database. Every analysis is already a folder (see reportfiles.py); this module lists them,
loads one, and keeps two small extras next to the report:

    feedback.json   findings a person marked as false positives (UI4)
"""
import json
import os
from pathlib import Path

VERDICT_STYLE = {            # label shown, and the word that carries the meaning without colour
    "Fix incomplete": "incomplete",
    "Possible missed sites": "review",
    "No remaining sites found": "complete",
    "Unverified": "unverified",
    "Out of scope": "out-of-scope",
}


def verdict_kind(verdict: str) -> str:
    """incomplete | review | complete | unverified | out-of-scope"""
    for start, kind in VERDICT_STYLE.items():
        if verdict.startswith(start):
            return kind
    return "unverified"


def reports_dir() -> Path:
    return Path(os.getenv("PS_REPORTS", "reports"))


def list_reports(base: Path | None = None) -> list[dict]:
    """One summary row per analysis folder, newest first."""
    base = Path(base) if base else reports_dir()
    rows = []
    for p in sorted(base.glob("*/report.json")) if base.exists() else []:
        try:
            r = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        meta = r.get("meta", {})
        rows.append({"folder": p.parent.name, "path": str(p.parent), "repo": meta.get("repo", p.parent.name),
                     "commit": r.get("commit", "")[:7], "created": meta.get("created", ""),
                     "verdict": r.get("verdict", ""), "kind": verdict_kind(r.get("verdict", "")),
                     "cwe": (r.get("spec") or {}).get("cwe", ""), "tier": r.get("tier", ""),
                     "verified": bool(r.get("verified")), "findings": len(r.get("findings", []))})
    return sorted(rows, key=lambda x: (x["created"], x["folder"]), reverse=True)


def load_report(folder: str | Path, base: Path | None = None) -> dict:
    p = Path(folder)
    if not p.is_absolute() and not p.exists():
        p = (Path(base) if base else reports_dir()) / folder
    return json.loads((p / "report.json").read_text())


def finding_key(f: dict) -> str:
    """A stable name for one finding inside one report."""
    return f"{f['type']}|{f['ref']}|{f['path']}|{f['line']}"


def load_feedback(folder: str | Path) -> dict:
    p = Path(folder) / "feedback.json"
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {}


def mark_false_positive(folder: str | Path, finding: dict, note: str = "") -> None:
    fb = load_feedback(folder)
    fb[finding_key(finding)] = {"label": "false positive", "note": note}
    (Path(folder) / "feedback.json").write_text(json.dumps(fb, indent=2))


def clear_feedback(folder: str | Path, finding: dict) -> None:
    fb = load_feedback(folder)
    fb.pop(finding_key(finding), None)
    (Path(folder) / "feedback.json").write_text(json.dumps(fb, indent=2))


def rule_bank(base: Path | None = None) -> list[dict]:
    """Every verified rule found in the report folders (UI7)."""
    rules = []
    for row in list_reports(base):
        if not row["verified"]:
            continue
        r = load_report(row["path"])
        origin = {"rule-based": "Static template", "llm": "LLM (Fix Analyst)", "manual": "Hand-written"}.get(
            r.get("tier", ""), r.get("tier", "") or "unknown")
        fp = sum(1 for _ in load_feedback(row["path"]))
        rule_id = next((t["rule_id"] for t in r.get("tried", []) if t.get("passed")), row["folder"])
        rules.append({"Rule": rule_id, "CWE": row["cwe"] or "-", "Origin": origin,
                      "Confidence": r.get("confidence") or "-", "Fix": f"{row['repo']} {row['commit']}",
                      "Findings": row["findings"], "Marked false positive": fp, "folder": row["folder"]})
    return rules


def read_audit_log(path: str | None = None, last: int = 50) -> list[dict]:
    """The latest model calls recorded by privacy.log_llm_call (UI8). The log never holds code."""
    path = path or os.getenv("PS_AUDIT_LOG")
    if not path or not Path(path).exists():
        return []
    out = []
    for line in Path(path).read_text().splitlines()[-last:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out[::-1]
