"""One function, two backends: Anthropic API (default) or a local Ollama model.

PS_BACKEND=anthropic | ollama
PS_MODEL=<model name>   e.g. claude-sonnet-5-5  or  qwen2.5-coder:7b
"""
import json
import os
import urllib.request

BACKEND = os.getenv("PS_BACKEND", "anthropic")
MODEL = os.getenv("PS_MODEL", "claude-sonnet-5-5" if BACKEND == "anthropic" else "qwen2.5-coder:7b")


def ask(system: str, user: str, max_tokens: int = 2500) -> str:
    if BACKEND == "ollama":
        body = json.dumps({
            "model": MODEL, "stream": False, "format": "json",
            "options": {"temperature": 0.2},
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request("http://localhost:11434/api/chat", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read())["message"]["content"]

    import anthropic  # pip install anthropic; needs ANTHROPIC_API_KEY
    client = anthropic.Anthropic()
    msg = client.messages.create(model=MODEL, max_tokens=max_tokens, temperature=0.2,
                                 system=system, messages=[{"role": "user", "content": user}])
    return "".join(b.text for b in msg.content if b.type == "text")


def parse_json(text: str) -> dict:
    """Pull the first JSON object out of a model reply."""
    text = text.strip().removeprefix("```json").removeprefix("```").removesuffix("```")
    start, end = text.find("{"), text.rfind("}")
    return json.loads(text[start:end + 1])
