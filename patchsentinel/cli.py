import argparse
import sys

from .gitutil import GitError
from .rulegen import SemgrepError
from .reportfiles import write_report
from .scan import audit


def main():
    ap = argparse.ArgumentParser(description="Check whether a Python security fix is complete.")
    ap.add_argument("repo", help="path to a local git repository")
    ap.add_argument("commit", help="the security-fix commit to audit")
    ap.add_argument("--branches", nargs="*", default=[], help="other branches to check, e.g. release/1.x")
    ap.add_argument("--rule", help="use a hand-written Semgrep rule file instead of the LLM")
    ap.add_argument("--no-llm", action="store_true", help="rule-based tier only (offline)")
    ap.add_argument("--out", default="reports", help="folder that holds one sub-folder per analysis")
    a = ap.parse_args()

    rule = open(a.rule).read() if a.rule else None
    try:
        report = audit(a.repo, a.commit, a.branches, rule_yaml=rule, use_llm=not a.no_llm)
    except (GitError, SemgrepError) as e:
        sys.exit(f"Error: {e}")
    folder = write_report(report, a.repo, a.out)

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
    for x in report["findings"]:
        where = f"{x['path']}:{x['line']}" + (f" in {x['function']}()" if x["function"] else "")
        note = "" if x["kind"] == "application code" else f"  ({x['kind']})"
        tag = x["type"] + (", review" if x["confidence"] == "review" else "")
        print(f"  [{tag}] {x['ref']} {where}  {x['code']}{note}  [{x['near']}]")
    for w in report["warnings"]:
        print(f"  Warning: {w}")
    print(f"Report folder: {folder}  (report.json, report.md, rule.yml, findings.csv)")


if __name__ == "__main__":
    main()