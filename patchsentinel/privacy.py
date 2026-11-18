"""Privacy controls for the LLM tier (feature F19): redact secrets, keep an audit log.

Nothing here runs unless an LLM call is about to be made. The static tier never sends code anywhere.
"""
import json
import os
import re
import time

_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED API KEY]"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED SLACK TOKEN]"),
    (re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token)(\s*[=:]\s*)(['\"])[^'\"\n]{4,}\3"),
     r"\1\2\3[REDACTED]\3"),
    (re.compile(r"(?i)\b(postgres(?:ql)?|mysql|mongodb|redis)://[^\s'\"]*:[^\s'\"@]+@"), r"\1://[REDACTED]@"),
]


def redact(text: str) -> tuple[str, int]:
    """Return the text with secrets replaced, and how many were replaced."""
    total = 0
    for pattern, repl in _PATTERNS:
        text, n = pattern.subn(repl, text)
        total += n
    return text, total


def log_llm_call(commit: str, backend: str, model: str, sent_chars: int, redactions: int) -> None:
    """Append one line per LLM call to the file named by PS_AUDIT_LOG (does nothing if unset).

    The log records that a call happened and how much was sent. It never stores the code.
    """
    path = os.getenv("PS_AUDIT_LOG")
    if not path:
        return
    entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "commit": commit, "backend": backend,
             "model": model, "chars_sent": sent_chars, "secrets_redacted": redactions}
    with open(path, "a") as f:
        f.write(json.dumps(entry) + "\n")
