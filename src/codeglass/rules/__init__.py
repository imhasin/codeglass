"""Per-language rule packs. ``rules_for(language)`` returns the LanguageRules
for a language id (TypeScript shares the JavaScript pack, C++ the C pack)."""

from __future__ import annotations

from typing import Dict

from .base import LanguageRules

_CACHE: Dict[str, LanguageRules] = {}

_PACK = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "javascript",
    "tsx": "javascript",
    "c": "c",
    "cpp": "c",
    "csharp": "csharp",
    "go": "go",
    "rust": "rust",
    "php": "php",
    "php-only": "php",
    "bash": "bash",
    "ruby": "ruby",
}


def rules_for(language: str) -> LanguageRules:
    pack = _PACK.get(language)
    if pack is None:
        return LanguageRules(language=language)
    if pack not in _CACHE:
        import importlib

        mod = importlib.import_module(f".{pack}", __name__)
        _CACHE[pack] = mod.RULES
    return _CACHE[pack]
