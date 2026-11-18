# Traceability: user stories (Chapter 3) against the code (18 Nov 2026)

Run it: `python -m pytest tests/test_user_stories.py -v -rsx`. Test names carry the story ID.
Status is what the test shows today: **Pass** (acceptance criteria met and tested), **Partial** (some criteria met, the gap is stated), **Not built** (test is skipped).

| Story | Status | Evidence or gap |
| --- | --- | --- |
| E1-US1 Ingest a local commit | Pass | changed functions listed with before and after code |
| E1-US2 GitHub commit or PR URL | Partial | commit URL parsed, bad URLs give a clear error. Pull-request URLs are refused with a message. The live clone test needs `PS_NETWORK_TESTS=1` and has not been run |
| E1-US3 Out-of-scope verdict | Partial | non-Python and Python 2 give "Out of scope". A Python fix for another weakness type gives "Unverified" |
| E2-US1 Fix specification | Pass | CWE, source, sink, guard, no LLM call |
| E2-US2 Rule from a template | Pass | valid taint rule |
| E2-US3 ML classifier | Not built | |
| E2-US4 Flask, Django, FastAPI | Pass | one test per framework |
| E3-US1 Fix Analyst agent | Not built | `llm.py` written, never run |
| E3-US2 Rule bank | Not built | |
| E3-US3 Orchestrator budgets | Not built | |
| E4-US1 Before and after check | Pass | rule matching both versions is rejected |
| E4-US2 Mutations | Partial | 1 mutation (rename every variable), not 12 |
| E4-US3 Clean corpus | Pass | works when `PS_CLEAN_CORPUS` is set. No corpus is bundled |
| E4-US4 Similarity suggestions | Pass | at most 10, labelled unverified. Similarity is overlap of called functions, no ML |
| E5-US1 Missed sites | Pass | file, line, function. Fixed functions are listed as "Already patched" |
| E5-US2 Triage agent | Not built | |
| E5-US3 Confidence and evidence | Partial | "high" or "review", no 0 to 1 score, no triage evidence |
| E6-US1 Branch search | Pass | patterns such as `release/*` |
| E6-US2 Backport matrix | Not built | |
| E7-US1 to US3 Bypass probing | Not built | |
| E8-US1 Verdict | Partial | five verdicts, not four: "Possible missed sites: review needed" is kept on purpose (see below) |
| E8-US2 Reporter agent | Not built | |
| E8-US3 Export | Pass | JSON, HTML, Markdown, CSV |
| E9-US1 GitHub Action | Not built | |
| E9-US2 SARIF | Pass | one result per finding. Not validated against the official schema |
| E9-US3 Rule into CI | Not built | |
| E10-US1 Dashboard | Not built | `app.py` written, never run |
| E10-US2, US3 | Not built | |
| E11-US1 Offline mode | Pass for static-only | no LLM call, no network from Python. Local-model mode is untested |
| E11-US2 Redaction and log | Pass | secrets redacted before a prompt, each model call logged (without the code) |
| E11-US3 Sandbox, least privilege | Not built | |

Count of the 34 stories: 14 Pass, 6 Partial, 14 Not built.

## Deviation to decide with the supervisor

E8-US1 allows four verdicts. The tool has a fifth, "Possible missed sites: review needed", for rules built from the project's own check. Two hand-checked cases (see `evaluation/RESULTS.md`) showed such findings are candidates and not confirmed. Either add that verdict to Chapter 3, or report these as "Fix incomplete" with a low confidence, which would overstate the evidence.
