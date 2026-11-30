"""UI1: the command-line interface.

    python -m patchsentinel.cli <repo or GitHub commit URL> [commit] [options]

Prints one line per stage, then the verdict, then one line per finding, then the report folder.
Exit code: 0 complete / unverified / out of scope, 1 fix incomplete, 2 the tool could not run.
"""
import argparse
import os
import sys
import tempfile

from . import llm
from .gitutil import GitError, fetch_github
from .reportfiles import write_report
from .rulegen import SemgrepError
from .scan import STAGES, audit

MODES = {"static": "rule-based tier only, nothing leaves the machine",
         "local": "rule-based tier, then a local Ollama model if needed",
         "api": "rule-based tier, then the Anthropic API if needed"}


def exit_code(verdict: str, fail_on_review: bool = False) -> int:
    if verdict == "Fix incomplete":
        return 1
    if fail_on_review and verdict.startswith("Possible missed sites"):
        return 1
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check whether a Python security fix is complete.")
    ap.add_argument("repo", help="path to a local git repository, or a GitHub commit URL")
    ap.add_argument("commit", nargs="?", default="HEAD", help="the security-fix commit to audit (not needed for a URL)")
    ap.add_argument("--token", default=os.getenv("GITHUB_TOKEN"), help="GitHub token for private repositories")
    ap.add_argument("--branches", nargs="*", default=[], help="other branches to check, e.g. release/1.x or 'release/*'")
    ap.add_argument("--rule", help="use a hand-written Semgrep rule file instead of building one")
    ap.add_argument("--mode", choices=list(MODES), default="api",
                    help="; ".join(f"{k}: {v}" for k, v in MODES.items()))
    ap.add_argument("--no-llm", action="store_true", help="same as --mode static")
    ap.add_argument("--out", "--output", dest="out", default="reports",
                    help="folder that holds one sub-folder per analysis")
    ap.add_argument("--fail-on-review", action="store_true",
                    help="also exit 1 when the verdict is 'Possible missed sites: review needed'")
    ap.add_argument("--quiet", action="store_true", help="do not print the stage lines")
    a = ap.parse_args(argv)
    mode = "static" if a.no_llm else a.mode
    if mode == "local":
        llm.BACKEND, llm.MODEL = "ollama", os.getenv("PS_MODEL", "qwen2.5-coder:7b")
    elif mode == "api":
        llm.BACKEND = "anthropic"

    def progress(n, name):
        if not a.quiet:
            print(f"[{n}/{len(STAGES)}] {name}", flush=True)

    clone = None
    try:
        rule = open(a.rule).read() if a.rule else None
        if a.repo.startswith("https://"):
            clone = tempfile.TemporaryDirectory()
            a.repo, a.commit = fetch_github(a.repo, clone.name, a.token)
        report = audit(a.repo, a.commit, a.branches, rule_yaml=rule, use_llm=mode != "static", progress=progress)
    except (GitError, SemgrepError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    folder = write_report(report, a.repo, a.out, meta={"mode": mode, "branches": a.branches})

    print(f"Verdict: {report['verdict']}")
    print(f"Fix commit: {report['commit'][:7]}")
    conf = f", confidence: {report['confidence']}" if report["confidence"] else ""
    print(f"Detector built by: {report['tier']}  (attempts: {report['attempts']}{conf})")
    if report["spec"]:
        print(f"Fix spec: {report['spec'].get('cwe')} | {report['spec'].get('guard')}")
    if report["checks"]:
        print("Checks:", ", ".join(f"{k}={'PASS' if v else 'FAIL'}" for k, v in report["checks"].items()))
    if report["reason"]:
        print(f"Reason: {report['reason']}")
    for c in report["changed_functions"]:
        print(f"  Changed function: {c['path']} {c['function']}()")
    for x in report["findings"]:
        where = f"{x['path']}:{x['line']}" + (f" in {x['function']}()" if x["function"] else "")
        note = "" if x["kind"] == "application code" else f"  ({x['kind']})"
        tag = x["type"] + (", review" if x["confidence"] == "review" else "")
        print(f"  [{tag}] {x['ref']} {where}  {x['code']}{note}  [{x['near']}]")
    for b in report["branch_status"]:
        print(f"  [Branch {b['status']}] {b['branch']}: {b['note']}")
    for sg in report["suggestions"]:
        print(f"  [Similar function, unverified] {sg['path']}:{sg['line']} {sg['function']}()  "
              f"like {sg['similar_to']}  (shares {', '.join(sg['shared_calls'][:3])})")
    for w in report["warnings"]:
        print(f"  Warning: {w}")
    print(f"Report folder: {folder}  (report.json, report.md, report.html, results.sarif, rule.yml, findings.csv)")
    return exit_code(report["verdict"], a.fail_on_review)


if __name__ == "__main__":
    sys.exit(main())
