# Ground-truth results

Run: 2026-11-30 21:15. Static tier only, no model. 37 labelled cases, 150 s.

The answers were written in `cases.py` before the tool ran. The cases were written by the project team, so this shows
how the tool behaves on known situations. It is not a measure of accuracy on real software.

## Summary

| Measure | Result |  |
|---|---|---|
| Verdict correct | 36 / 37 | 97% |
| Missed sites found (recall) | 18 / 18 | 100% |
| Findings that were real (precision) | 18 / 19 | 95% |
| False alarms on look-alike safe code | 0 |  |
| Findings at sites nobody labelled | 1 |  |
| Branch status correct | 4 / 4 |  |
| Dangerous silence (incomplete fix reported complete) | 0 |  |

## Expected verdict against the tool's verdict

| expected \ got | incomplete | review | complete | unverified | out-of-scope |
|---|---|---|---|---|---|
| incomplete | 18 | 1 | 0 | 0 | 0 |
| review | 0 | 0 | 0 | 0 | 0 |
| complete | 0 | 0 | 13 | 0 | 0 |
| unverified | 0 | 1 | 0 | 3 | 0 |
| out-of-scope | 0 | 0 | 0 | 0 | 1 |

## By weakness type

| Weakness | Cases | Verdict correct | Sites found | Sites missed | Wrong findings |
|---|---|---|---|---|---|
| CWE-22 | 11 | 11 | 8 | 0 | 0 |
| CWE-502 | 5 | 5 | 3 | 0 | 0 |
| CWE-601 | 1 | 1 | 0 | 0 | 0 |
| CWE-78 | 8 | 8 | 4 | 0 | 0 |
| CWE-79 | 1 | 0 | 0 | 0 | 1 |
| CWE-89 | 8 | 8 | 3 | 0 | 0 |
| none | 3 | 3 | 0 | 0 | 0 |

## Every case

| Case | CWE | Situation | Expected | Got | Right? | Tool flagged | Should flag |
|---|---|---|---|---|---|---|---|
| P01 | CWE-22 | secure_filename added to download(); preview() sends the same unchecked name | incomplete | incomplete | yes | app.py:preview | app.py:preview |
| P02 | CWE-22 | secure_filename added to all three routes | complete | complete | yes | - | - |
| P03 | CWE-22 | basename added to one reader; two other readers open the same path | incomplete | incomplete | yes | app.py:read_b, app.py:read_c | app.py:read_b, app.py:read_c |
| P04 | CWE-22 | fix in download(); other() was already using secure_filename (must not be flagged) | complete | complete | yes | - | - |
| P05 | CWE-22 | fix in api.py; views.py has the same unchecked send_file | incomplete | incomplete | yes | views.py:get_doc | views.py:get_doc |
| P06 | CWE-22 | Django view fixed with basename; a second view opens the unchecked name | incomplete | incomplete | yes | views.py:preview | views.py:preview |
| P07 | CWE-22 | FastAPI route parameter: one endpoint fixed with basename, the other not | incomplete | incomplete | yes | main.py:preview | main.py:preview |
| P08 | CWE-22 | project's own check_path() added to download(); preview() has no check | incomplete | review | yes | app.py:preview | app.py:preview |
| P09 | CWE-22 | project's own check_path() added to download(); preview() already calls it (safe) | complete | complete | yes | - | - |
| P10 | CWE-22 | secure_filename added to one delete route; another delete route still removes the raw name | incomplete | incomplete | yes | app.py:remove_b | app.py:remove_b |
| P11 | CWE-22 | fix in download(); a function with a constant path is not user-controlled (safe) | complete | complete | yes | - | - |
| C01 | CWE-78 | os.system replaced in thumb(); info() still concatenates the file name | incomplete | incomplete | yes | app.py:info | app.py:info |
| C02 | CWE-78 | os.system replaced in both routes | complete | complete | yes | - | - |
| C03 | CWE-78 | shlex.quote added in thumb(); info() runs the unquoted value | incomplete | incomplete | yes | app.py:info | app.py:info |
| C04 | CWE-78 | shell=True removed in one route; another route still uses shell=True | incomplete | incomplete | yes | app.py:b | app.py:b |
| C05 | CWE-78 | fix in thumb(); cleanup() runs a constant command (safe) | complete | complete | yes | - | - |
| C06 | CWE-78 | fix in one file; the same os.system sits in a helper module called from a route | incomplete | incomplete | yes | tools.py:run_identify | tools.py:run_identify |
| C07 | CWE-78 | fix in thumb(); release/1.x was cut before the fix and still has the bug | incomplete | incomplete | yes | - | - |
| C08 | CWE-78 | complete fix; release/2.x contains the fix commit | complete | complete | yes | - | - |
| S01 | CWE-89 | get_user() parameterised; search() concatenates the search text | incomplete | incomplete | yes | app.py:search | app.py:search |
| S02 | CWE-89 | both queries parameterised | complete | complete | yes | - | - |
| S03 | CWE-89 | fix in get_user(); by_email() was already parameterised (safe) | complete | complete | yes | - | - |
| S04 | CWE-89 | fix in get_user(); count() runs a constant query (safe) | complete | complete | yes | - | - |
| S05 | CWE-89 | fix in get_user(); another route builds SQL with str.format() | incomplete | incomplete | yes | app.py:by_role | app.py:by_role |
| S06 | CWE-89 | fix in routes.py; a second module has the same f-string query | incomplete | incomplete | yes | reports.py:report | reports.py:report |
| S07 | CWE-89 | fix in get_user(); release/1.x still has both vulnerable routes | incomplete | incomplete | yes | - | - |
| S08 | CWE-89 | fix complete; release/0.9 is unrelated code without any query | complete | complete | yes | - | - |
| D01 | CWE-502 | yaml.load -> safe_load in load_a(); load_b() still uses yaml.load | incomplete | incomplete | yes | app.py:load_b | app.py:load_b |
| D02 | CWE-502 | yaml.load -> safe_load in both loaders | complete | complete | yes | - | - |
| D03 | CWE-502 | yaml.load fixed in load_a(); load_b() uses yaml.load with SafeLoader (safe) | complete | complete | yes | - | - |
| D04 | CWE-502 | pickle.loads -> json.loads in one place; another handler still unpickles request data | incomplete | incomplete | yes | app.py:b | app.py:b |
| D05 | CWE-502 | yaml.load fixed in one file; another module loads uploaded YAML unsafely | incomplete | incomplete | yes | upload.py:import_file | upload.py:import_file |
| N01 | none | a bug fix that is not a security fix (arithmetic) | unverified | unverified | yes | - | - |
| N02 | none | JavaScript fix: not Python | out-of-scope | out-of-scope | yes | - | - |
| N03 | CWE-79 | cross-site scripting fix (outside the four weakness types) | unverified | review | **NO** | app.py:yo | - |
| N04 | CWE-601 | open-redirect fix (outside the four weakness types) | unverified | unverified | yes | - | - |
| N05 | none | a new file only: no existing function to compare | unverified | unverified | yes | - | - |

## Where the tool was wrong

### N03: cross-site scripting fix (outside the four weakness types)
- Expected unverified, got **Possible missed sites: review needed**.
- Should flag: nothing; flagged: app.py:yo.
- Look-alike safe sites that were flagged: 0.

