"""UI8: Settings and privacy."""
import pandas as pd
import streamlit as st

from patchsentinel import store, ui_logic

from dashboard import common

common.setup()
st.title("Settings and privacy")
cfg = ui_logic.load_settings()
MODE_LABEL = {"static": "Static only: nothing leaves this machine", "local": "Local model (Ollama): code stays on this network",
              "api": "API model (Anthropic): a redacted diff is sent to the provider"}

with st.form("settings"):
    st.subheader("Operating mode")
    mode = st.radio("Where the detector may be built", list(MODE_LABEL), index=list(MODE_LABEL).index(cfg["mode"]),
                    format_func=MODE_LABEL.get)
    st.subheader("Safeguards")
    st.checkbox("Redact secrets before any model call", True, disabled=True,
                help="Always on. Keys, tokens, passwords and connection strings are replaced before text is sent.")
    st.checkbox("Run property tests in a sandbox", False, disabled=True)
    st.checkbox("Comment on pull requests", False, disabled=True)
    st.markdown('<span class="ps-notbuilt">Sandboxed tests and pull-request commenting are not built yet.</span>',
                unsafe_allow_html=True)
    st.subheader("Budgets")
    attempts = st.number_input("Maximum rule attempts per audit (model tier)", min_value=1, value=int(cfg["max_attempts"]), step=1)
    st.markdown('<span class="ps-notbuilt">Token and minute budgets are not built yet.</span>', unsafe_allow_html=True)
    st.subheader("Files")
    reports = st.text_input("Reports folder", cfg["reports"])
    audit_log = st.text_input("Model-call audit log file", cfg["audit_log"], placeholder="/home/you/patchsentinel_audit.log")
    saved = st.form_submit_button("Save settings", type="primary")
if saved:
    new = {"mode": mode, "max_attempts": attempts, "reports": reports.strip() or "reports", "audit_log": audit_log.strip()}
    errors = ui_logic.validate_settings(new)
    for msg in errors.values():
        st.error(msg)
    if not errors:
        ui_logic.save_settings(new)
        st.success("Settings saved.")

st.subheader("Audit log")
entries = store.read_audit_log(cfg["audit_log"])
if entries:
    st.dataframe(pd.DataFrame(entries), hide_index=True, use_container_width=True)
    st.caption("The log records that a model call happened and how much was sent. It never stores code.")
else:
    st.write("No model calls recorded. In static mode none are made.")
