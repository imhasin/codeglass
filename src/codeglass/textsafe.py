"""Helpers for showing untrusted text (the analysed code itself, decoded
strings, LLM output) on a terminal or in a report without letting it inject
terminal escape sequences or visually reorder text."""

from __future__ import annotations

import re

# C0 controls except \t and \n, DEL, C1 controls.
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Unicode bidi controls (Trojan Source, CVE-2021-42574) and other invisible
# formatting characters that can make displayed text differ from real text.
BIDI_CHARS = "‪‫‬‭‮⁦⁧⁨⁩‎‏؜"
_BIDI = re.compile("[" + BIDI_CHARS + "]")
_INVISIBLE = re.compile("[​‌‍⁠﻿]")


def clean(text: object, keep_newlines: bool = False) -> str:
    """Strip control/bidi characters. Bidi controls are replaced with a
    visible marker so the reader sees that something was there."""
    s = str(text)
    if not keep_newlines:
        s = s.replace("\r", " ").replace("\n", " ")
    else:
        s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _BIDI.sub("␣", s)  # visible "open box" placeholder
    s = _INVISIBLE.sub("", s)
    if keep_newlines:
        return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", s)
    return _CTRL.sub("", s)


def short(text: object, limit: int = 120) -> str:
    s = clean(text)
    s = " ".join(s.split())
    if len(s) > limit:
        return s[: max(0, limit - 1)] + "…"
    return s


def has_bidi(text: str) -> bool:
    return bool(_BIDI.search(text))


def mask(value: str, keep: int = 2) -> str:
    """Mask a secret the same way scansecret-core does: first/last `keep`
    characters visible, the rest replaced."""
    if len(value) <= keep * 2 + 2:
        return "*" * len(value)
    return value[:keep] + "*" * min(12, len(value) - keep * 2) + value[-keep:]
