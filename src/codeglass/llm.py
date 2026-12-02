"""Optional ``--explain`` layer: sends the code plus the offline analysis to
Anthropic's API and asks for a plain-language walkthrough.

This is the ONLY part of codeglass that talks to the network, and it runs
only when ``--explain`` is given. The API key is read from the environment
(``ANTHROPIC_API_KEY``), never from the command line. Values the secret
scanner found are replaced with placeholders before sending.
"""

from __future__ import annotations

import json
from typing import List, Optional, Tuple

from .model import Analysis

DEFAULT_MODEL = "claude-opus-5-5"
MAX_SEND_BYTES = 400_000
MAX_TOKENS = 16_000

SYSTEM = (
    "You are a patient code explainer for a security student working on CTF challenges and lab exercises. "
    "Explain what the given code does in plain language: its purpose, how execution flows from the entry points, "
    "what each important function does, which inputs are attacker-controlled, and which operations are "
    "security-relevant and why. Use the offline static-analysis report as hints but correct it where it is wrong. "
    "Point to line numbers. Describe weaknesses and how the code should be fixed; do not write exploit payloads. "
    "Keep it structured with short headings and bullet points."
)

WARNING = (
    "codeglass: --explain sends the analysed code and its offline report to Anthropic's API (off this machine). "
    "Detected secret values are redacted first, but anything else in the code is sent as-is."
)


class ExplainError(Exception):
    pass


def redact(text: str, secrets: List[str]) -> Tuple[str, int]:
    n = 0
    for i, s in enumerate(sorted(set(secrets), key=len, reverse=True)):
        if len(s) >= 4 and s in text:
            n += text.count(s)
            text = text.replace(s, f"<REDACTED_SECRET_{i + 1}>")
    return text, n


def compact_report(a: Analysis) -> str:
    d = {
        "language": a.language,
        "summary": a.summary,
        "program_kind": [k.get("kind") for k in a.archetypes],
        "entry_points": a.entry_points[:30],
        "outline": a.outline[:40],
        "functions": [{"name": f.qualname, "line": f.line, "summary": f.summary} for f in a.functions[:120]],
        "routes": [r.to_dict() for r in a.routes[:60]],
        "flows": [{"from": f"{fl.source_kind}:{fl.source}@L{fl.source_line}", "to": f"{fl.sink_kind}:{fl.sink}@L{fl.sink_line}"}
                  for fl in a.flows[:60]],
        "findings": [{"severity": f.severity, "title": f.title, "line": f.line} for f in a.findings[:60]],
        "notes": a.notes[:20],
    }
    return json.dumps(d, ensure_ascii=False, default=str)


def explain(a: Analysis, source: str, model: str = DEFAULT_MODEL, question: Optional[str] = None) -> str:
    try:
        import anthropic
    except ImportError as e:
        raise ExplainError("the 'anthropic' package is not installed; install with: pip install 'codeglass[llm]'") from e
    secrets = list(getattr(a, "secret_raw", []) or [])
    code, n_code = redact(source, secrets)
    report, _ = redact(compact_report(a), secrets)
    size = len(code.encode("utf-8"))
    if size > MAX_SEND_BYTES:
        raise ExplainError(f"input is {size} bytes, above the --explain limit of {MAX_SEND_BYTES}; analyse a smaller "
                           f"excerpt (nothing was sent)")
    numbered = "\n".join(f"{i:>5}| {line}" for i, line in enumerate(code.split("\n"), 1))
    ask = question or "Explain what this code does and how it works."
    user = (f"{ask}\n\nFile: {a.path} ({a.language_display})\n\n<offline_report>\n{report}\n</offline_report>\n\n"
            f"<code>\n{numbered}\n</code>")
    client = anthropic.Anthropic()
    try:
        with client.messages.stream(
            model=model,
            max_tokens=MAX_TOKENS,
            system=SYSTEM,
            messages=[{"role": "user", "content": user}],
        ) as stream:
            msg = stream.get_final_message()
    except anthropic.AuthenticationError as e:
        raise ExplainError("authentication failed: set ANTHROPIC_API_KEY in the environment") from e
    except anthropic.APIConnectionError as e:
        raise ExplainError("could not reach the Anthropic API (network error)") from e
    except anthropic.RateLimitError as e:
        raise ExplainError("rate limited by the Anthropic API; try again later") from e
    except anthropic.APIStatusError as e:
        raise ExplainError(f"Anthropic API error (HTTP {e.status_code})") from e
    if msg.stop_reason == "refusal":
        return "(The model declined to explain this code.)"
    text = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", "") == "text").strip()
    if msg.stop_reason == "max_tokens":
        text += "\n\n(The explanation was cut off at the output limit.)"
    if n_code:
        text += f"\n\n({n_code} secret value(s) were redacted before sending.)"
    return text or "(empty response)"
