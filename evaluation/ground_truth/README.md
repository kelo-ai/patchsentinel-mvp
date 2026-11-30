# Ground-truth suite: how to prove the analysis is right

## What it is

37 small repositories, each with a security fix on top of an initial commit. For every one, `cases.py` states
the correct answer **before** the tool runs: whether the fix is complete, which functions are still vulnerable,
and which look-alike functions are safe and must not be flagged. `run.py` builds each repository, runs the static
tier (no model) and scores it.

| Group | Cases | What it checks |
| --- | --- | --- |
| Path traversal (CWE-22) | P01 to P11 | missed sibling, several siblings, other file, Django and FastAPI, own check, already-safe sibling, constant path |
| Command injection (CWE-78) | C01 to C08 | `os.system`, `shlex.quote`, `shell=True`, constant command, helper module, unpatched and patched branch |
| SQL injection (CWE-89) | S01 to S08 | f-string, concatenation, `.format`, already-parameterised, constant query, other module, branches |
| Unsafe deserialisation (CWE-502) | D01 to D05 | `yaml.load`, `SafeLoader` look-alike, `pickle`, other module |
| Outside the tool's remit | N01 to N05 | non-security change, JavaScript, XSS, open redirect, new file only |

## Run it

```bash
python evaluation/ground_truth/run.py                      # writes RESULTS.md and results.json here
python evaluation/ground_truth/run.py --materialise ~/gt   # keeps the repos; ~/gt/GUIDE.md lists path, commit, expected answer
```

Open any repo from `GUIDE.md` in the dashboard (Audit a new fix, Local repository) and compare the screen with the
"Expected" column. That is the demonstration for a supervisor: a known answer, shown live.

## What the numbers prove, and what they do not

They prove the tool does what it was designed to do on the situations its designers thought of: it finds a missed
sibling, stays silent when the fix is complete, does not flag look-alike safe code, labels branches correctly and
refuses to guess outside its scope. Each case is a regression test: if a change breaks one, the table shows which.

They do **not** prove accuracy on real software. The cases were written by the team that built the tool, they use the
code shapes the tool understands, and they are small. Real projects are harder: on 33 real fixes only 7 produced a
verified rule, and none of the findings hand-checked so far was exploitable (`evaluation/RESULTS.md`). Report the
ground-truth table as "behaves as designed" and the real-project tables as "what happens in practice", never as one number.

## The honest case: N03

The XSS fix (N03) was labelled "unverified" because XSS is outside the four weakness types. The tool instead built a rule
from the generic "project's own check" shape and flagged `yo()`, which really is vulnerable. The label was left as written
(changing labels after seeing results is exactly what this suite must not do), so the table counts it as a wrong verdict.
Read it as: the tool can do better than its stated scope here, and the scope statement is conservative.

## How to prove a result on a real repository

1. Read the finding in the code panel and trace it from the web request or caller to the dangerous call.
2. Check whether the library already makes it safe (the SQLAlchemy and `zipfile` cases in `evaluation/RESULTS.md`).
3. Where it is safe to do so, reproduce on a throwaway local copy. Never test anyone else's running system.
4. Record the outcome in `evaluation/RESULTS.md`: finding, check, result. Count real findings only after this.
5. For a recall figure, use fixes where a second patch is known to exist, run the tool on the first fix, and check whether
   it flags what the second patch changed. The GitPython case (`1b0d2d9b`, missed `Head.checkout()`) is one such case,
   and the tool did not catch it.
