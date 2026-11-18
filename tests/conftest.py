"""Shared helpers: build a small Git repository with a security fix in it."""
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def write(repo, files):
    for rel, text in files.items():
        p = Path(repo) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


@pytest.fixture
def make_repo(tmp_path):
    """make_repo(before, after) -> path of a repository where

    commit 1 holds `before`, branch `release/1.x` is cut there, and commit 2 (HEAD) is the fix.
    `before` and `after` map file names to source; a plain string means the file app.py.
    """
    count = [0]

    def build(before, after, message="Security fix"):
        count[0] += 1
        repo = tmp_path / f"repo{count[0]}"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "user.email", "test@example.com")
        git(repo, "config", "user.name", "test")
        before = {"app.py": before} if isinstance(before, str) else before
        after = {"app.py": after} if isinstance(after, str) else after
        write(repo, before)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "initial")
        git(repo, "branch", "release/1.x")
        write(repo, after)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", message)
        return str(repo)

    return build


def sites(report, kind="Missed site"):
    """Function names of the findings of one type, sorted."""
    return sorted(f["function"] for f in report["findings"] if f["type"] == kind)
