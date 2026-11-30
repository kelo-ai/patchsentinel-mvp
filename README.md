# PatchSentinel

Checks whether a Python security fix is complete. It reads a fix commit, builds a Semgrep
rule from it, accepts the rule only if the fix itself proves it right, then searches the
repository and other branches for places the fix missed.

**Status (30 Nov 2026):** dashboard (UI1 to UI4, UI6 to UI8) and a 37-case ground-truth suite added; see below. Earlier status (16 Nov 2026): the pipeline is complete and tested from the fix commit through
the Semgrep stage. It uses no LLM and no ML. On 33 real fixes from public projects it
verified a rule for 7 (2 before the fix-derived rules were improved). All 7 are "review"
confidence and their findings have not been checked by hand. See `evaluation/RESULTS.md` before relying on it.

## Pipeline

```
fix commit
  -> gitutil     code before and after the fix
  -> templates   read the fix, write candidate Semgrep rules
  -> rulegen     verify each candidate against the fix (Semgrep)
  -> scan        run the verified rule on the repository and other branches (Semgrep)
  -> report      verdict, findings, the rule, and what was tried
```

### Fix shapes the static tier recognises

| Shape | Example |
| --- | --- |
| Catalogue sanitiser added | `safe_join`, `secure_filename`, `os.path.basename`, `shlex.quote` |
| Unsafe call replaced | `yaml.load` -> `yaml.safe_load` or a safe `Loader`; `pickle.loads`, `os.system` removed |
| `shell=True` removed | `subprocess.run(cmd, shell=True)` -> `subprocess.run([...])` |
| SQL query parameterised | `execute(f"...{x}")` -> `execute("... ?", (x,))` |
| Project's own check added | any new call that guards a value the function already used, such as `_validate_id(x)` |

### Verification

A rule is accepted only if, inside the functions the fix touched, it is a valid rule, fires
before the fix, stays silent after the fix, and still fires after local variables are
renamed. Set `PS_CLEAN_CORPUS=/path` to also require silence on a folder of clean code.
Hits outside the fixed functions are not failures. They are the candidate missed sites.

### Confidence

- **high**: catalogue rule whose sources are web-request inputs. Verdict: `Fix incomplete`.
- **review**: parameter-flow rule (any function parameter is treated as possible input),
  including every "project's own check" rule. Verdict: `Possible missed sites: review needed`.
  These are noisy and need a person to check them.

### What a "project's own check" rule reads from the fix

- **The guard**: the new call the fix added (`_validate_id(x)`, `use(self._safe_join(x))`, `if not PATTERN.fullmatch(x): raise`).
- **The dangerous calls**: only calls the guarded value reaches after the guard, and only their arguments.
- **Other checks** already in the function, so values they protect are not flagged.
- **Trusted parameters**: parameters that reach the same calls unchecked after the fix (a base folder), so they are not treated as input.

### Ranking of findings

Findings carry `rank`, `near` and `kind`. Order: same class, same file, same folder, same
package, elsewhere; within each, application code, vendored, example or script, test code.

If no rule passes, the verdict is `Unverified` with the reason. The tool does not guess.

## Setup

```bash
pip install -r requirements.txt     # Python 3.10 or newer, and Git
```

Semgrep must be on PATH. If it does not install on Windows, run the tool under WSL.

## Use

```bash
python -m patchsentinel.cli <repo> <fix-commit> --mode static --branches 'release/*'   # writes reports/<repo>_<commit>_<time>/
python -m patchsentinel.cli <repo> <fix-commit> --rule my_rule.yml     # verify your own rule
python -m patchsentinel.cli https://github.com/<owner>/<repo>/commit/<sha> --mode static
streamlit run app.py                                                    # dashboard
```

Command line (UI1): prints one line per stage (1/5 to 5/5), the verdict, the findings and the report folder.
Exit code: `0` complete, unverified or out of scope; `1` fix incomplete (so CI can fail; add `--fail-on-review` to
fail on "review needed" too); `2` the tool could not run. `--mode static|local|api` picks where a detector may be built.

### Dashboard (UI2, UI3, UI4, UI6, UI7, UI8)

`streamlit run app.py` opens five pages: **Audit a new fix**, **Reports** (verdict first, findings table,
click a row for the code, evidence and the fix's own diff, mark false positives), **Backport matrix**,
**Rule bank** (with audited fixes per weakness class) and **Settings and privacy** (mode, attempts, audit log).
It reads the report folders; there is no database. Not built yet, and shown as such on the page: bypass probing (UI5),
posting to GitHub (UI9 comment is shown as a preview only), sandboxed tests, token and minute budgets, Report privately.

## Tests and proof

```bash
python -m pytest tests -q                        # unit, user-story and dashboard tests (need Semgrep: Linux, macOS or WSL)
python evaluation/ground_truth/run.py            # 37 labelled repositories: scores the tool against known answers
python evaluation/ground_truth/run.py --materialise ~/gt   # also keep the repos on disk (GUIDE.md lists them) to open in the dashboard
```

See `evaluation/ground_truth/README.md` for what these numbers do and do not show.

Each run writes a new folder `reports/<repo>_<commit>_<date-time>/` with `report.json`, `report.md`,
`rule.yml` and `findings.csv`. Earlier reports are never overwritten. Use `--out DIR` to change `reports`.

Demo repositories with deliberately incomplete fixes:

```bash
bash demo/make_demo_repo.sh /tmp/filehub && bash demo/make_more_demos.sh /tmp
python -m patchsentinel.cli /tmp/filehub HEAD --branches release/1.x --no-llm
```

## Tests

```bash
python -m pytest tests -q           # 96 tests, 17 skipped (stories not built), 4 expected failures (partly built), about 2 minutes (most of it is Semgrep)
```

| File | Covers |
| --- | --- |
| `tests/test_static_analysis.py` | reading Python code, recognising fix shapes, rule building (no Semgrep) |
| `tests/test_verification.py` | each verification check, the mutation, scanning test and vendor folders |
| `tests/test_user_stories.py` | one acceptance test per user story of Chapter 3; see `TRACEABILITY.md` |
| `tests/test_audit.py` | whole pipeline on generated Git repositories: four weakness types, Flask, FastAPI and Django inputs, branches, error cases |

## Known limits

- Web-request sources and the dangerous call must be in the same function for a high-confidence rule. Semgrep's free engine does not follow values across functions.
- "Project's own check" rules with a general dangerous call (`open`, `os.path.isfile`) are very noisy: one real fix gave 299 findings. Ranking helps, but it does not remove them.
- Other checks are recognised by name (`validate`, `check`, `is_`, ...) or by a condition that raises. A check with an unusual name is missed.
- A fix made only of a condition (`if ".." in name: return`) adds no call, so no rule is built.
- Python 3 only, function level. Semgrep's registry rules were not available where this was built, so there is no comparison with stock Semgrep rules yet.
- The LLM fallback (`llm.py`) is written but has never been run.