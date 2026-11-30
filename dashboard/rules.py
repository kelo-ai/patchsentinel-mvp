"""UI7: Rule bank and recurrence."""
import pandas as pd
import streamlit as st

from patchsentinel import store, ui_logic

from dashboard import common

common.setup()
st.title("Rule bank")
rules = store.rule_bank()
c1, c2, c3 = st.columns(3)
c1.metric("Verified rules", len(rules))
c2.metric("Rules written by a model", sum(r["Origin"].startswith("LLM") for r in rules))
c3.metric("Findings marked false positive", sum(r["Marked false positive"] for r in rules))
if rules:
    st.dataframe(pd.DataFrame(rules).drop(columns=["folder"]), hide_index=True, use_container_width=True)
else:
    st.info("No verified rule yet. A rule appears here when an audit builds one that passes all checks.")

st.subheader("Audited fixes per weakness class")
period = st.radio("Period", ["7 days", "30 days", "90 days", "All"], index=3, horizontal=True)
days = {"7 days": 7, "30 days": 30, "90 days": 90, "All": None}[period]
counts = ui_logic.recurrence(days=days)
if counts:
    st.bar_chart(pd.Series(counts, name="Audited fixes"), horizontal=True)
    st.caption("This counts the fixes audited here for each weakness class. It shows how often a class is fixed again "
               "only for the repositories that were audited.")
else:
    st.write("Nothing in this period.")
