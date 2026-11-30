"""UI2: Audit a New Fix."""
import os
import tempfile

import streamlit as st

from patchsentinel import llm, ui_logic
from patchsentinel.gitutil import GitError, fetch_github
from patchsentinel.reportfiles import write_report
from patchsentinel.rulegen import SemgrepError
from patchsentinel.scan import STAGES, audit

from dashboard import common

common.setup()
st.title("Audit a new fix")
st.caption("Check whether a Python security fix is complete: the tool builds a detector from the fix, "
           "proves the detector on the fix itself, then searches for what the fix missed.")

cfg = ui_logic.load_settings()
MODE_LABEL = {"static": "Static only (nothing leaves this machine)", "local": "Local model (Ollama)",
              "api": "API model (Anthropic)"}

source = st.radio("Fix source", ["GitHub URL", "Local repository"], horizontal=True)
src = "github" if source == "GitHub URL" else "local"
url = path = commit = ""
if src == "github":
    url = st.text_input("Commit URL", placeholder="https://github.com/owner/repo/commit/abc1234")
    token = st.text_input("GitHub token (private repositories only)", type="password") or None
else:
    token = None
    c1, c2 = st.columns([3, 1])
    path = c1.text_input("Repository folder", placeholder="/home/you/projects/filehub")
    commit = c2.text_input("Commit hash", placeholder="4e4ae91")

branches = st.text_input("Branches to scan", placeholder="release/*   (separate several with commas)")
ca, cb, cc = st.columns(3)
chk_sites = ca.checkbox("Missed sites", True)
chk_branches = cb.checkbox("Other branches", True)
cc.checkbox("Bypass probing", False, disabled=True)
cc.markdown('<span class="ps-notbuilt">Not built yet</span>', unsafe_allow_html=True)
mode = st.radio("Detector mode", list(MODE_LABEL), index=list(MODE_LABEL).index(cfg["mode"]),
                format_func=MODE_LABEL.get, horizontal=True)
rule_file = st.file_uploader("Optional: use your own Semgrep rule instead of building one", type=["yml", "yaml"])

if st.button("Start audit", type="primary"):
    errors = ui_logic.validate_audit_form(src, url=url, path=path, commit=commit, branches=branches,
                                          checks={"sites": chk_sites, "branches": chk_branches})
    for field, msg in errors.items():
        st.error(msg, icon=None)
    if not errors:
        if mode == "local":
            llm.BACKEND, llm.MODEL = "ollama", os.getenv("PS_MODEL", "qwen2.5-coder:7b")
        elif mode == "api":
            llm.BACKEND = "anthropic"
        if cfg["audit_log"]:
            os.environ["PS_AUDIT_LOG"] = cfg["audit_log"]
        bar = st.progress(0.0, text="Starting")
        log = st.empty()
        lines = []

        def progress(n, name):
            lines.append(f"{n}/{len(STAGES)}  {name}")
            bar.progress((n - 1) / len(STAGES), text=name)
            log.code("\n".join(lines), language=None)

        try:
            with tempfile.TemporaryDirectory() as tmp:
                if src == "github":
                    repo, sha = fetch_github(url.strip(), tmp, token)
                else:
                    repo, sha = path.strip(), commit.strip()
                rule = rule_file.read().decode() if rule_file else None
                rep = audit(repo, sha, ui_logic.split_branches(branches), rule_yaml=rule, use_llm=mode != "static",
                            progress=progress, check_sites=chk_sites, check_branches=chk_branches,
                            max_llm_tries=int(cfg["max_attempts"]))
                folder = write_report(rep, repo, cfg["reports"],
                                      meta={"mode": mode, "branches": ui_logic.split_branches(branches)})
        except (GitError, SemgrepError, OSError) as e:
            bar.empty()
            st.error(f"The audit could not run: {e}")
            st.stop()
        bar.progress(1.0, text="Done")
        common.open_report(folder.name)
