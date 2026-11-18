import io
import subprocess
import tarfile
from pathlib import Path


class GitError(RuntimeError):
    """A problem with the repository or commit that the user can act on."""


def git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True,
                          text=True, check=True).stdout


def resolve(repo: str, ref: str) -> str:
    """Turn any ref (HEAD, a branch, a short hash) into a full commit hash."""
    try:
        return git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    except subprocess.CalledProcessError as e:
        raise GitError(f"'{ref}' is not a commit in {repo}: {e.stderr.strip()}") from e
    except FileNotFoundError as e:
        raise GitError("git is not installed or not on PATH") from e


def parents(repo: str, sha: str) -> list[str]:
    return git(repo, "rev-list", "--parents", "-n", "1", sha).split()[1:]


def changed_py_files(repo: str, commit: str) -> list[str]:
    # --root makes the very first commit of a repository show its files too
    out = git(repo, "diff-tree", "--root", "--no-commit-id", "--name-only", "-r", commit)
    return [f for f in out.splitlines() if f.endswith(".py")]


def file_at(repo: str, commit: str, path: str) -> str:
    try:
        return git(repo, "show", f"{commit}:{path}")
    except subprocess.CalledProcessError:
        return ""  # file did not exist at that commit


def commit_diff(repo: str, commit: str) -> str:
    return git(repo, "show", "--unified=6", "--format=%s%n%n%b", commit, "--", "*.py")


def snapshot(repo: str, commit: str, dest: Path) -> Path:
    """Export the whole repository as it was at `commit` into `dest`."""
    data = subprocess.run(["git", "-C", repo, "archive", commit],
                          capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(dest, filter="data")
    return dest
