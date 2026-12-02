"""Language registry: ids, display names, file extensions, grammar loaders
and LangSpec classes. Grammars are imported lazily, so a missing optional
grammar only disables that one language."""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from .base import LangSpec


@dataclass(frozen=True)
class LangDef:
    id: str
    display: str
    extensions: tuple
    grammar_module: str
    grammar_func: str
    spec_path: str  # "module:Class"


LANGS: Dict[str, LangDef] = {d.id: d for d in [
    LangDef("python", "Python", (".py", ".pyw", ".pyi"), "tree_sitter_python", "language", "python:PythonSpec"),
    LangDef("javascript", "JavaScript", (".js", ".mjs", ".cjs", ".jsx"), "tree_sitter_javascript", "language",
            "javascript:JavaScriptSpec"),
    LangDef("typescript", "TypeScript", (".ts", ".mts", ".cts"), "tree_sitter_typescript", "language_typescript",
            "javascript:TypeScriptSpec"),
    LangDef("tsx", "TypeScript (TSX)", (".tsx",), "tree_sitter_typescript", "language_tsx", "javascript:TsxSpec"),
    LangDef("c", "C", (".c", ".h"), "tree_sitter_c", "language", "c:CSpec"),
    LangDef("cpp", "C++", (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".ino"), "tree_sitter_cpp", "language", "c:CppSpec"),
    LangDef("csharp", "C#", (".cs", ".csx"), "tree_sitter_c_sharp", "language", "csharp:CSharpSpec"),
    LangDef("go", "Go", (".go",), "tree_sitter_go", "language", "go:GoSpec"),
    LangDef("rust", "Rust", (".rs",), "tree_sitter_rust", "language", "rust:RustSpec"),
    LangDef("php", "PHP", (".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phps", ".pht", ".inc"), "tree_sitter_php",
            "language_php", "php:PhpSpec"),
    LangDef("ruby", "Ruby", (".rb", ".erb", ".rake", ".gemspec"), "tree_sitter_ruby", "language", "ruby:RubySpec"),
    LangDef("php-only", "PHP", (), "tree_sitter_php", "language_php_only", "php:PhpSpec"),
    LangDef("bash", "Shell (bash/sh)", (".sh", ".bash", ".zsh", ".ksh"), "tree_sitter_bash", "language", "bash:BashSpec"),
    LangDef("html", "HTML", (".html", ".htm", ".xhtml", ".shtml", ".svg", ".vue", ".aspx", ".cshtml",
                             ".jsp", ".ejs", ".hbs", ".twig"),
            "tree_sitter_html", "language", ""),
    LangDef("css", "CSS", (".css",), "tree_sitter_css", "language", ""),
]}

ALIASES = {
    "py": "python", "python3": "python", "js": "javascript", "node": "javascript", "jsx": "javascript", "ts": "typescript",
    "c++": "cpp", "cxx": "cpp", "cs": "csharp", "c#": "csharp", "dotnet": "csharp", "golang": "go", "rs": "rust",
    "htm": "html", "web": "html", "php5": "php", "php7": "php", "sh": "bash", "shell": "bash", "zsh": "bash", "rb": "ruby",
}

_LANG_CACHE: Dict[str, object] = {}
_SPEC_CACHE: Dict[str, LangSpec] = {}


def normalize_lang(name: str) -> Optional[str]:
    n = name.strip().lower()
    n = ALIASES.get(n, n)
    return n if n in LANGS else None


def by_extension(path: str) -> Optional[str]:
    low = path.lower()
    best = None
    for d in LANGS.values():
        for ext in d.extensions:
            if low.endswith(ext) and (best is None or len(ext) > best[1]):
                best = (d.id, len(ext))
    return best[0] if best else None


def get_language(lang_id: str):
    """tree_sitter.Language for an id (raises ImportError if the grammar is missing)."""
    if lang_id in _LANG_CACHE:
        return _LANG_CACHE[lang_id]
    import tree_sitter

    d = LANGS[lang_id]
    mod = importlib.import_module(d.grammar_module)
    lang = tree_sitter.Language(getattr(mod, d.grammar_func)())
    _LANG_CACHE[lang_id] = lang
    return lang


def get_spec(lang_id: str) -> Optional[LangSpec]:
    if lang_id in _SPEC_CACHE:
        return _SPEC_CACHE[lang_id]
    d = LANGS.get(lang_id)
    if d is None or not d.spec_path:
        return None
    mod_name, cls_name = d.spec_path.split(":")
    mod = importlib.import_module(f".{mod_name}", __name__)
    spec = getattr(mod, cls_name)()
    _SPEC_CACHE[lang_id] = spec
    return spec


def available() -> List[str]:
    out = []
    for lid in LANGS:
        try:
            get_language(lid)
            out.append(lid)
        except Exception:  # pragma: no cover - missing optional grammar
            pass
    return out
