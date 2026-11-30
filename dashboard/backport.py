"""UI6: Backport matrix."""
import streamlit as st

from patchsentinel import ui_logic

from dashboard import common

common.setup()
st.title("Backport matrix")
st.caption("Which audited fixes reached which branches. Only audits that scanned branches appear.")
rows, cols = ui_logic.backport_matrix()
if not rows:
    st.info("No audit has scanned branches yet. Run an audit with Other branches ticked and a pattern like release/*.")
    st.stop()
head = "".join(f"<th>{c}</th>" for c in cols)
body = ""
for r in rows:
    tds = "".join(f"<td>{common.cell(r['cells'][c]['status'], r['cells'][c]['note'])}</td>" if c in r["cells"]
                  else "<td><span class='ps-muted'>not scanned</span></td>" for c in cols)
    body += f"<tr><td><b>{r['fix']}</b><div class='ps-muted'>{r['cwe']}</div></td>{tds}</tr>"
st.markdown(f"<table class='ps-matrix'><tr><th>Fix</th>{head}</tr>{body}</table>", unsafe_allow_html=True)
st.markdown("**Legend** &nbsp; " + " &nbsp; ".join(common.cell(s) for s in ["Fixed", "Missing", "Not present", "Unverified"]),
            unsafe_allow_html=True)
st.caption("Fixed: the fix is there and no site matches. Missing: a site on that branch still matches the rule. "
           "Not present: the vulnerable pattern is not on that branch. Unverified: no verified detector, or branch not found.")
pick = st.selectbox("Open the audit for", [r["folder"] for r in rows],
                    format_func=lambda n: next(r["fix"] for r in rows if r["folder"] == n))
if st.button("Open report"):
    common.open_report(pick)
