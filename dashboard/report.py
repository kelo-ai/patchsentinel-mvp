"""UI3: Completeness report, and UI4: finding detail."""
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from patchsentinel import store, ui_logic

from dashboard import common

common.setup()
rows = store.list_reports()
if not rows:
    st.title("Reports")
    st.info("No audits yet. Start with Audit a new fix.")
    if st.button("Audit a new fix", type="primary"):
        st.switch_page("dashboard/audit.py")
    st.stop()

names = [r["folder"] for r in rows]
current = st.session_state.get("report")
idx = names.index(current) if current in names else 0
by_name = {r["folder"]: r for r in rows}
folder = st.selectbox("Audit", names, index=idx, format_func=lambda n: (
    f"{by_name[n]['repo']}  {by_name[n]['commit']}  |  {by_name[n]['created']}  |  {by_name[n]['verdict'].split(':')[0]}"))
st.session_state["report"] = folder
path = Path(by_name[folder]["path"])
rep = store.load_report(path)
fb = store.load_feedback(path)
spec = rep.get("spec") or {}

# --- top card: the verdict comes first
left, right = st.columns([3, 2])
with left:
    st.markdown(common.badge(rep["verdict"]), unsafe_allow_html=True)
    if rep["verdict"] != common.KINDS[store.verdict_kind(rep["verdict"])][0]:
        st.markdown(f"**{rep['verdict']}**")
    st.markdown(f'<span class="ps-muted">{by_name[folder]["repo"]} &middot; fix commit <code>{rep["commit"][:7]}</code>'
                f'{" &middot; " + spec["cwe"] if spec.get("cwe") else ""} &middot; {by_name[folder]["created"]}</span>',
                unsafe_allow_html=True)
    if rep.get("reason"):
        st.write(rep["reason"])
with right:
    if st.button("Audit a new fix"):
        st.switch_page("dashboard/audit.py")

findings = rep["findings"]
c1, c2, c3, c4 = st.columns(4)
c1.metric("Missed sites", sum(f["type"] == "Missed site" for f in findings))
c2.metric("Other-branch sites", sum(f["type"] == "Other branch" for f in findings))
c3.metric("Similar functions (unverified)", len(rep.get("suggestions", [])))
c4.metric("Detector checks passed", f"{sum(rep['checks'].values())}/{len(rep['checks'])}" if rep["checks"] else "0/0")
if rep.get("confidence") == "review" and findings:
    st.warning("These are candidates for a person to check, not confirmed vulnerabilities. "
               "The rule follows a function parameter, not a web request.")

main, side = st.columns([5, 3])
with main:
    st.subheader("Findings")
    if findings:
        df = pd.DataFrame([{"#": f.get("rank"), "Result": f["type"], "Branch / commit": f["ref"],
                            "Location": f"{f['path']}:{f['line']}", "Function": f["function"] or "-",
                            "Near the fix": f["near"], "Code kind": f["kind"],
                            "Confidence": f["confidence"] or "-",
                            "Status": "False positive" if store.finding_key(f) in fb else "Open"} for f in findings])
        sel = st.dataframe(df, hide_index=True, use_container_width=True, on_select="rerun",
                           selection_mode="single-row", key=f"tbl-{folder}")
        picked = sel["selection"]["rows"][0] if sel["selection"]["rows"] else None
    else:
        picked = None
        st.write("No site matches the verified rule." if rep["verified"] else
                 "No findings: no detector passed the checks, so nothing is reported as a finding.")

    if picked is not None:                      # UI4
        f = findings[picked]
        st.subheader(f"Finding {f.get('rank')}: {f['path']}:{f['line']}")
        st.markdown(common.code_panel(f.get("context") or [{"line": f["line"], "text": f["code"]}], f["line"]),
                    unsafe_allow_html=True)
        st.markdown("**Evidence**")
        for e in ui_logic.evidence(rep, f):
            st.markdown(f"- {e}")
        ch = ui_logic.suggested_change(rep, f)
        if ch["diff"]:
            st.markdown(f"**How the fix changed `{ch['function']}`**  (apply the same change here, then re-run the audit)")
            st.code(ch["diff"], language="diff")
        b1, b2, _ = st.columns([2, 2, 3])
        if store.finding_key(f) in fb:
            if b1.button("Undo false positive"):
                store.clear_feedback(path, f)
                st.rerun()
        elif b1.button("Mark as false positive"):
            store.mark_false_positive(path, f)
            st.rerun()
        b2.button("Report privately", disabled=True, help="Not built yet")

    if rep.get("suggestions"):
        with st.expander(f"Similar functions the tool could not verify ({len(rep['suggestions'])})"):
            st.caption("Not findings. The detector did not pass its checks; these functions only share calls "
                       "with the changed one.")
            st.dataframe(pd.DataFrame(rep["suggestions"]), hide_index=True, use_container_width=True)
    if rep.get("changed_functions"):
        with st.expander("Functions the fix changed"):
            for c in rep["changed_functions"]:
                st.markdown(f"`{c['path']}` &middot; `{c['function']}()`")

with side:
    st.subheader("Detector checks")
    if rep["checks"]:
        for k, v in rep["checks"].items():
            st.markdown(f"{'✓' if v else '✕'} **{'Pass' if v else 'Fail'}** &nbsp; {k.replace('_', ' ')}",
                        unsafe_allow_html=True)
    else:
        st.write("No detector was built.")
    st.caption(f"Built by: {rep['tier']} &middot; attempts: {rep['attempts']}" +
               (f" &middot; confidence: {rep['confidence']}" if rep.get("confidence") else ""))
    if spec:
        st.subheader("Fix specification")
        st.json(spec, expanded=False)
    if rep.get("rule_yaml"):
        st.subheader("Verified rule")
        st.code(rep["rule_yaml"], language="yaml")
        st.download_button("Download rule (add to CI)", rep["rule_yaml"], file_name="patchsentinel_rule.yml")
    st.subheader("Export report")
    for label, name, mime in [("report.json", "report.json", "application/json"), ("SARIF", "results.sarif", "application/json"),
                              ("CSV", "findings.csv", "text/csv"), ("Markdown", "report.md", "text/markdown"),
                              ("HTML", "report.html", "text/html")]:
        if (path / name).exists():
            st.download_button(label, (path / name).read_text(), file_name=name, mime=mime, key=f"dl-{name}")
    st.caption("Open pull request: not built yet.")
    with st.expander("Pull-request comment (preview, not posted)"):
        st.code(ui_logic.pr_comment(rep), language="markdown")
