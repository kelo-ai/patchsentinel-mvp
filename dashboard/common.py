"""Shared look and small helpers for every dashboard page."""
import html
import os

import streamlit as st

from patchsentinel import store, ui_logic

# label, symbol, text colour, background. The symbol and the words carry the meaning; colour only supports them.
KINDS = {
    "incomplete":   ("Fix incomplete",        "▲", "#9A3412", "#FFEDD5"),
    "review":       ("Review needed",         "◆", "#854D0E", "#FEF9C3"),
    "complete":     ("No remaining sites",    "✓", "#166534", "#DCFCE7"),
    "unverified":   ("Unverified",            "?",      "#1E40AF", "#DBEAFE"),
    "out-of-scope": ("Out of scope",          "–", "#374151", "#E5E7EB"),
}
CELL = {"Fixed": ("#166534", "#DCFCE7", "✓"), "Missing": ("#991B1B", "#FEE2E2", "✕"),
        "Not present": ("#374151", "#E5E7EB", "–"), "Unverified": ("#1E40AF", "#DBEAFE", "?")}

CSS = """
<style>
.block-container {padding-top: 2.2rem; max-width: 1180px;}
h1, h2, h3 {letter-spacing: -0.01em;}
.ps-badge {display:inline-flex; align-items:center; gap:.5rem; padding:.35rem .8rem; border-radius:6px;
           font-weight:600; font-size:1.05rem;}
.ps-card {border:1px solid #D9DEE4; border-radius:8px; padding:1rem 1.2rem; background:#fff;}
.ps-muted {color:#5B6673; font-size:.92rem;}
.ps-code {margin-bottom:1rem; font-family:ui-monospace,Menlo,Consolas,monospace; font-size:.86rem; background:#F4F6F8;
          border:1px solid #D9DEE4; border-radius:6px; overflow-x:auto;}
.ps-code div {padding:.05rem .7rem; white-space:pre;}
.ps-code .hit {background:#FFEDD5; border-left:4px solid #9A3412; font-weight:600;}
.ps-code .no {color:#8A94A1; display:inline-block; width:3.2rem;}
.ps-cell {display:inline-block; padding:.2rem .6rem; border-radius:5px; font-weight:600; font-size:.88rem;}
table.ps-matrix {border-collapse:collapse; width:100%;}
table.ps-matrix th, table.ps-matrix td {border:1px solid #D9DEE4; padding:.5rem .7rem; text-align:left; vertical-align:top;}
table.ps-matrix th {background:#F4F6F8;}
.ps-notbuilt {color:#5B6673; font-style:italic;}
</style>
"""


def setup() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def badge(verdict: str) -> str:
    label, sym, fg, bg = KINDS[store.verdict_kind(verdict)]
    return f'<span class="ps-badge" style="color:{fg};background:{bg}"><span aria-hidden="true">{sym}</span>{label}</span>'


def cell(status: str, note: str = "") -> str:
    fg, bg, sym = CELL.get(status, CELL["Unverified"])
    n = f'<div class="ps-muted">{html.escape(note)}</div>' if note else ""
    return f'<span class="ps-cell" style="color:{fg};background:{bg}">{sym} {html.escape(status)}</span>{n}'


def code_panel(context: list[dict], hit_line: int) -> str:
    rows = []
    for c in context:
        cls = ' class="hit"' if c["line"] == hit_line else ""
        rows.append(f'<div{cls}><span class="no">{c["line"]}</span>{html.escape(c["text"])}</div>')
    return f'<div class="ps-code">{"".join(rows)}</div>'


def reports_base():
    return ui_logic.load_settings()["reports"]


def not_built(text: str) -> None:
    st.markdown(f'<span class="ps-notbuilt">Not built yet: {html.escape(text)}</span>', unsafe_allow_html=True)


def open_report(folder: str) -> None:
    st.session_state["report"] = folder
    st.switch_page("dashboard/report.py")
