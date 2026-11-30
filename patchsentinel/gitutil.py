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
    message = ""
    for _ in range(2):                      # a large repository cloned without file contents can fail once on a bad download
        proc = subprocess.run(["git", "-C", repo, "archive", commit], capture_output=True)
        if proc.returncode == 0:
            break
        message = proc.stderr.decode(errors="replace").strip()
    else:
        raise GitError(f"git could not export commit {commit[:7]}: {message or 'no message from git'}. "
                       "If the repository was cloned from GitHub, check the network connection and try again.")
    data = proc.stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(dest, filter="data")
    return dest


# ---------- branches by pattern (E6-US1) ----------

def expand_branches(repo: str, patterns: list[str]) -> list[str]:
    """Turn names and patterns such as release/* into the branches that exist, in a stable order."""
    import fnmatch
    names = [n for n in git(repo, "for-each-ref", "--format=%(refname:short)", "refs/heads", "refs/remotes").split()
             if not n.endswith("/HEAD")]
    out: list[str] = []
    for p in patterns:
        hit = [n for n in names if fnmatch.fnmatch(n, p) or fnmatch.fnmatch(n.split("/", 1)[-1], p)] \
            if any(c in p for c in "*?[") else [p]
        out += [n for n in sorted(hit) if n not in out]
    return out


# ---------- GitHub commit URLs (E1-US2) ----------

_GITHUB = __import__("re").compile(r"^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/(commit|pull)/([\w]+)/?$")


def parse_github_url(url: str) -> tuple[str, str, str, str]:
    """(owner, repo, 'commit' | 'pull', sha or number). Raises GitError for anything else."""
    m = _GITHUB.match(url.strip())
    if not m:
        raise GitError("Not a GitHub commit URL. Expected https://github.com/<owner>/<repo>/commit/<sha>")
    return m.group(1), m.group(2), m.group(3), m.group(4)


def fetch_github(url: str, dest: Path, token: str | None = None) -> tuple[str, str]:
    """Clone the repository behind a GitHub commit URL into `dest`. Returns (repo path, commit sha).

    Pull-request URLs are not supported yet: give the URL of the fix commit.
    """
    owner, name, kind, ref = parse_github_url(url)
    if kind == "pull":
        raise GitError("Pull-request URLs are not supported yet. Open the pull request and paste the URL "
                       "of the fix commit instead (https://github.com/<owner>/<repo>/commit/<sha>).")
    auth = f"{token}@" if token else ""
    repo = str(Path(dest) / name)
    proc = subprocess.run(["git", "clone", "--quiet", "--filter=blob:none", "--no-checkout",
                           f"https://{auth}github.com/{owner}/{name}.git", repo],
                          capture_output=True, text=True, env={**__import__("os").environ, "GIT_TERMINAL_PROMPT": "0"})
    if proc.returncode:
        raise GitError("Repository not found or not accessible. For a private repository set a token "
                       "(--token or GITHUB_TOKEN).")
    return repo, resolve(repo, ref)