"""LLM access with a zero-key offline fallback.

When ANTHROPIC_API_KEY is set, calls Claude. Otherwise returns "" so callers
fall back to their deterministic offline path — this lets the whole app (and
the test suite, and a fresh clone) run with no key at all.
"""

from __future__ import annotations

import json
import os
import re

MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-haiku-4-5-20251001")


def have_key() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


def complete(prompt: str, max_tokens: int = 700) -> str:
    """Return model text, or '' if no key / call fails (caller uses fallback)."""
    if not have_key():
        return ""
    try:
        from anthropic import Anthropic

        client = Anthropic()
        resp = client.messages.create(
            model=MODEL,
            max_tokens=max_tokens,
            messages=[{"role": "user", "content": prompt}],
        )
        return resp.content[0].text
    except Exception as e:  # network/key/quota — degrade to offline
        print(f"[llm] falling back to offline ({e})")
        return ""


def extract_json(text: str) -> dict:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
    m = re.search(r"\{.*\}", text, re.DOTALL)
    return json.loads(m.group(0) if m else text)
