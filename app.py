"""PatchSentinel dashboard.   Run:  streamlit run app.py"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import streamlit as st

from patchsentinel import ui_logic

st.set_page_config(page_title="PatchSentinel", layout="wide")
os.environ["PS_REPORTS"] = ui_logic.load_settings()["reports"]
pages = [st.Page("dashboard/audit.py", title="Audit a new fix", default=True),
         st.Page("dashboard/report.py", title="Reports"),
         st.Page("dashboard/backport.py", title="Backport matrix"),
         st.Page("dashboard/rules.py", title="Rule bank"),
         st.Page("dashboard/settings.py", title="Settings and privacy")]
st.navigation(pages, position="top").run()
