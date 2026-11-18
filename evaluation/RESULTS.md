# First run on real security fixes (16 Nov 2026)

Static tier only. No LLM, no ML.

## What was run

- Six public Python projects were cloned: calibre-web, OctoPrint, changedetection.io, mlflow, gradio, Flask-AppBuilder.
- `pick_commits.py` selected commits whose message mentions a security keyword (path traversal, SQL injection, CVE-20, safe_load and similar), that change at least one `.py` file and at most 25 files. Up to 8 newest per project: 33 commits.
- `run_static_tier.py` ran fix analysis, rule generation and verification on each. Where a rule was verified it also scanned the whole repository at the fix commit.

## Result

| Outcome | Commits |
| --- | --- |
| Rule verified | 2 |
| No fix shape recognised | 15 |
| Rule built, but it still fires inside the fixed code | 12 |
| Rule built, but it does not fire before the fix | 2 |
| Rule built, but tied to variable names (fails the mutation check) | 2 |
| Tool crashed | 0 |

Both verified rules are parameter-flow rules ("review" confidence). No rule with web-request sources was verified.

| Fix | Rule | Findings | Near the fix |
| --- | --- | --- | --- |
| gradio e65d2e18, path traversal in FileExplorer | value reaches `os.path.join` without `_safe_join` | 14 | none (all in other folders) |
| gradio ea5bef27, `shell=True` removed | parameter reaches `subprocess(..., shell=True)` | 1 | none |

None of the 15 findings was checked by hand. They are candidates, not confirmed vulnerabilities.

## What this shows

1. The demo repositories were not representative. They put the web request and the dangerous call in one function. In real code the fixed function receives the value as a parameter.
2. Real fixes mostly add the project's own check (`_validate_path_component`, `_check_path_is_safe`, `self._safe_join`), not a catalogue function. Only about 3 of 33 used one.
3. A rule built from one new guard is too simple when the function has other guards already: the rule keeps flagging values those older guards protect (12 commits).
4. Parameter-flow rules with a general sink such as `os.path.join` are noisy (14 findings, none near the fix).

## Limits of this run

- The commits were chosen by keyword, not labelled by hand. Several are outside the four weakness types (XSS, authentication bypass, open redirect, a dependency bump), so "no fix shape recognised" is the right answer for some of them.
- 33 commits from 6 projects is a small sample. It is not the MoreFixes or PySecDB data.
- It measures whether a rule can be built and verified. It does not measure whether findings are real.

## Repeat it

```bash
mkdir repos && cd repos
git clone --filter=blob:none --no-checkout https://github.com/gradio-app/gradio.git   # and the others
cd ..
python evaluation/pick_commits.py repos 8 > candidates.json
python evaluation/run_static_tier.py repos candidates.json results.json
```

Results will differ as the projects add commits. The exact commits used are in `candidates_2026-11-16.json`.

---

# Second run, same 33 commits, after improving fix-derived rules (16 Nov 2026)

Changes: the rule now reads all checks in the fixed function, takes only calls reached after
the guard as dangerous calls (arguments only), leaves out parameters the fix left unchecked,
and ignores hits inside the guard's own new helper. Still no LLM and no ML.

| Outcome | First run | Second run |
| --- | --- | --- |
| Rule verified | 2 | 7 |
| Rule built, but it still fires inside the fixed code | 12 | 5 |
| Rule built, but it does not fire before the fix | 2 | 4 |
| Rule built, but fails the mutation check | 2 | 0 |
| No fix shape recognised | 15 | 17 |
| Tool crashed | 0 | 0 |

All 7 verified rules are "review" confidence. None of the findings was checked by hand.

| Fix | Guard read from the fix | Findings | Nearest |
| --- | --- | --- | --- |
| Flask-AppBuilder 0379d552, SQL injection in order by | `self._get_attr` around `query.order_by` | 3 | `order_by` built from `order_column` in the mongoengine and generic interfaces |
| OctoPrint 0de0e4ea, SD file transfer | `os.path.basename` before `startFileTransfer` | 0 | |
| changedetection.io acc4533f, path traversal | `self._resolve_watch_config_path` before `open`, `os.path.isfile` | 299 | 6 same class, 11 same folder, 282 same package (247 in tests) |
| changedetection.io 65517a9c, jq env disclosure | `validate_jq_expression` before `jq.compile` | 0 | |
| gradio e65d2e18, FileExplorer path traversal | `self._safe_join` before `os.path.join` | 14 | 1 same package, 13 elsewhere (11 in demo or script code) |
| gradio ea5bef27, `shell=True` removed | catalogue rule, parameter sources | 1 | demo script |
| mlflow 520a21ba, tar path traversal | `_safe_extractall` in place of `tar.extractall` | 3 | `extractall` in a test, `mlflow/projects/utils.py`, a dev script |

## Reading these numbers honestly

1. 7 of 33 means a rule passed the checks. It does not mean 7 incomplete fixes were found.
2. The Flask-AppBuilder and mlflow findings look like the same kind of code as the fix and are the first ones worth checking by hand.
3. The 299 findings of acc4533f are noise: `open` and `os.path.isfile` are called everywhere. A rule like this needs a limit or a better filter before it is useful.
4. Two commits moved from "still fires" to "no shape" or "does not fire before": the stricter choice of dangerous calls leaves them with no rule. Unverified is the correct answer there.
5. 17 commits still have no recognised shape. Several are outside the weakness types (XSS, authentication, dependency bump).

Results: `results_2026-11-16_v2.json`.
