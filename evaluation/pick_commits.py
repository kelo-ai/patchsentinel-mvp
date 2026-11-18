"""Pick candidate security-fix commits from cloned repositories by commit message.

Selection is by keyword only, so some candidates will not be security fixes. That is
reported as it is found; nothing is hand-picked to make results look better.

Usage: python evaluation/pick_commits.py <folder of cloned repos> <max commits per repo> > candidates.json
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(sys.argv[1])
PER_REPO = int(sys.argv[2])
PATTERN = (r"path traversal|directory traversal|sql injection|command injection|shell injection|"
           r"safe_load|shlex\.quote|secure_filename|safe_join|CVE-20|arbitrary file|unsafe deserial|"
           r"\bRCE\b|sanitiz(e|ing) (file|path|input)")

rows = []
for repo in sorted(p for p in ROOT.iterdir() if (p / ".git").exists()):
    log = subprocess.run(["git", "-C", str(repo), "log", "--no-merges", "-i", "-E", f"--grep={PATTERN}",
                          "--format=%H%x09%ad%x09%s", "--date=short"],
                         capture_output=True, text=True).stdout.splitlines()
    kept = 0
    for line in log:
        sha, date, subject = line.split("\t", 2)
        names = subprocess.run(["git", "-C", str(repo), "diff-tree", "--no-commit-id", "--name-only", "-r", sha],
                               capture_output=True, text=True).stdout.splitlines()
        py = [n for n in names if n.endswith(".py")]
        if not py or len(names) > 25:          # skip non-Python commits and very large commits
            continue
        rows.append({"repo": repo.name, "sha": sha, "date": date, "subject": subject[:90],
                     "py_files": len(py), "files": len(names)})
        kept += 1
        if kept >= PER_REPO:
            break
    print(f"{repo.name}: {len(log)} keyword matches, kept {kept}", file=sys.stderr)

json.dump(rows, sys.stdout, indent=1)
