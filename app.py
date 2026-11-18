import streamlit as st

from patchsentinel.scan import audit

st.set_page_config(page_title="PatchSentinel", layout="wide")
st.title("PatchSentinel")
st.caption("Check whether a Python security fix is complete")

with st.form("audit"):
    c1, c2 = st.columns(2)
    repo = c1.text_input("Local repository path", "/tmp/filehub")
    commit = c2.text_input("Fix commit", "HEAD")
    branches = st.text_input("Other branches to check (comma-separated)", "release/1.x")
    rule_file = st.file_uploader("Optional: use a hand-written Semgrep rule instead of the LLM",
                                 type=["yml", "yaml"])
    use_llm = st.checkbox("Use an LLM if the rule-based tier cannot build a verified detector", True)
    go = st.form_submit_button("Audit fix")

if go:
    rule = rule_file.read().decode() if rule_file else None
    with st.spinner("Building and verifying a detector from the fix..."):
        try:
            r = audit(repo, commit, [b.strip() for b in branches.split(",") if b.strip()], rule_yaml=rule, use_llm=use_llm)
        except Exception as e:  # show the real cause instead of a stack trace
            st.error(f"Audit failed: {e}")
            st.stop()

    if r["verdict"] == "Fix incomplete":
        st.error(f"Verdict: {r['verdict']}")
    elif r["verified"] and not r["verdict"].startswith("Possible"):
        st.success(f"Verdict: {r['verdict']}")
    else:
        st.warning(f"Verdict: {r['verdict']}")

    missed = sum(f["type"] == "Missed site" for f in r["findings"])
    other = sum(f["type"] == "Other branch" for f in r["findings"])
    passed = sum(r["checks"].values())
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Missed sites", missed)
    m2.metric("Unpatched branch sites", other)
    m3.metric("Detector checks passed", f"{passed}/{len(r['checks'])}")
    m4.metric("Detector built by", r["tier"])

    st.subheader("Findings")
    if r["findings"]:
        st.dataframe([{"Result": f["type"], "Branch/commit": f["ref"], "File": f["path"],
                       "Line": f["line"], "Code": f["code"]} for f in r["findings"]],
                     use_container_width=True, hide_index=True)
    else:
        st.write("No remaining sites match the verified rule.")

    left, right = st.columns(2)
    with left:
        st.subheader("Detector checks")
        for name, ok in r["checks"].items():
            st.write(("✅ " if ok else "❌ ") + name.replace("_", " "))
        if r["spec"]:
            st.subheader("Fix specification")
            st.json(r["spec"])
    with right:
        st.subheader("Verified rule (add to CI)")
        st.code(r["rule_yaml"], language="yaml")
        st.download_button("Download rule", r["rule_yaml"], file_name="patchsentinel_rule.yml")
