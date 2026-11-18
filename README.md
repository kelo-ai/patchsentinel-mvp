# PatchSentinel

Checks whether a Python security fix is complete. It reads a fix commit, builds a Semgrep
rule from it, accepts the rule only if the fix itself proves it right, then searches the
repository and other branches for places the fix missed.

**Status (16 Nov 2026):** the pipeline is complete and tested from the fix commit through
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
python -m patchsentinel.cli <repo> <fix-commit> --branches release/1.x --no-llm   # writes reports/<repo>_<commit>_<time>/
python -m patchsentinel.cli <repo> <fix-commit> --rule my_rule.yml     # verify your own rule
streamlit run app.py                                                    # dashboard (not yet run end to end)
```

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