"""Language detection for pasted snippets: explicit --lang, file extension,
shebang, then content heuristics, and finally a trial parse of the top
candidates (fewest error nodes wins). Heuristics are plain substring checks
on a bounded prefix of the input - no backtracking regexes."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .langs import by_extension, normalize_lang

SAMPLE = 64 * 1024


def _lines(text: str) -> List[str]:
    return [ln.strip() for ln in text.splitlines()[:2000]]


def score(text: str) -> Dict[str, float]:
    t = text[:SAMPLE]
    low = t.lower()
    lines = _lines(t)
    s: Dict[str, float] = {k: 0.0 for k in ("python", "javascript", "typescript", "c", "cpp", "csharp", "go", "rust", "html", "css",
                                            "php", "bash", "ruby")}

    def starts(prefixes, lang, w):
        for ln in lines:
            if ln.startswith(prefixes):
                s[lang] += w

    def has(subs, lang, w):
        for sub in subs:
            if sub in t:
                s[lang] += w

    stripped = low.lstrip()
    # HTML
    if stripped.startswith(("<!doctype", "<html", "<?xml", "<head", "<body", "<div", "<form", "<script", "<!--")):
        s["html"] += 6
    s["html"] += min(6, low.count("</div>") + low.count("</p>") + low.count("</a>") + low.count("</script>") * 2
                     + low.count("</form>") * 2 + low.count("<br") + low.count("<input") + low.count("</span>"))
    # Python
    starts(("def ", "class ", "import ", "from ", "elif ", "async def ", "@app.", "@router."), "python", 1.5)
    has(("self.", "__name__", "__init__", "print(", "True", "False", "None", "elif ", "except ", ":\n", "lambda "), "python", 0.6)
    s["python"] += sum(1 for ln in lines if ln.endswith(":") and ln.startswith(("if ", "for ", "while ", "def ", "with ", "try", "else")))
    # JavaScript
    starts(("function ", "const ", "let ", "var ", "export ", "import ", "module.exports", "document.", "window.", "$(", "async function"),
           "javascript", 1.0)
    has(("=>", "===", "!==", "console.log", "document.", "window.", "require(", ".then(", "addEventListener", "undefined",
         "JSON.", "innerHTML", "fetch("), "javascript", 0.8)
    # TypeScript (JS signals plus types)
    has((": string", ": number", ": boolean", ": any", "interface ", "implements ", "readonly ", ": void", "as const",
         "private ", "public ", "Promise<", "<T>", "enum ", ": Request", ": Response"), "typescript", 0.9)
    s["typescript"] += s["javascript"] * 0.6
    # C / C++
    starts(("#include", "#define", "#ifdef", "#ifndef", "#pragma", "typedef "), "c", 1.5)
    has(("int main(", "printf(", "malloc(", "->", "char *", "char*", "sizeof(", "NULL", "unsigned ", "void *", "struct "), "c", 0.6)
    has(("std::", "cout", "cin", "template<", "template <", "namespace ", "nullptr", "::", "class ", "public:", "private:",
         "#include <iostream>", "#include <vector>", "#include <string>"), "cpp", 0.8)
    s["cpp"] += s["c"] * 0.5
    # C#
    starts(("using System", "namespace ", "[HttpGet", "[HttpPost", "[DllImport", "[Route", "public class ", "internal class "),
           "csharp", 1.5)
    has(("static void Main", "Console.WriteLine", "string[] args", "public static", "var ", " get; set; ", "IActionResult",
         "async Task", "new List<", ".ToString()", "foreach (var"), "csharp", 0.8)
    # Go
    starts(("package ", "func ", "import (", "go func", "defer "), "go", 2.0)
    has((":= ", "fmt.", "err != nil", "chan ", "interface{}", "[]byte", "func (", "go func"), "go", 0.8)
    # Rust
    starts(("fn ", "pub fn ", "use ", "impl ", "struct ", "let mut ", "#[", "mod ", "pub struct", "async fn"), "rust", 1.2)
    has(("let mut ", "::new(", "println!", "&mut ", "-> ", "match ", "Option<", "Result<", ".unwrap()", "Vec<", "impl ", "&str",
         "Some(", "Ok("), "rust", 0.7)
    # CSS
    css_like = sum(1 for ln in lines if ln.endswith(("{", "}", ";")) and ":" in ln and "(" not in ln and "=" not in ln)
    s["css"] += min(8, css_like * 0.5)
    starts(("@media", "@import", "@font-face", "@keyframes", ":root", "body {", "html {", "* {"), "css", 2.0)
    if "function" in low or "=>" in t or "def " in t:
        s["css"] -= 4
    # PHP
    if "<?php" in low or "<?=" in t:
        s["php"] += 8
    has(("$_GET[", "$_POST[", "$_REQUEST[", "$_SERVER[", "$_FILES[", "$_SESSION[", "->query(", "mysqli_", "echo $", "isset($",
         "function __construct", "$this->", "require_once", "include_once"), "php", 1.2)
    # ruby
    starts(("require ", "require_relative ", "def ", "class ", "module ", "attr_accessor", "puts ", "end"), "ruby", 0.5)
    has((".each do", "=> ", "params[:", "do |", "nil?", "attr_", "<%= ", "ERB.new", ".to_s", "puts ", "require '", "end\n"), "ruby", 0.5)
    if "do |" in t or "params[:" in t or "require '" in low or ".each do" in t:
        s["ruby"] += 2
    # shell
    starts(("if [", "if [[", "for ", "while ", "done", "fi", "esac", "export ", "echo ", "cd ", "sudo ", "set -e", "#!/"), "bash", 0.6)
    has(("$(", "${", "&&", " | grep", "2>/dev/null", " -eq ", " -ne ", "; then", "; do", "$1", "$@"), "bash", 0.5)
    # disambiguation
    if s["html"] >= 6:
        for k in s:
            if k != "html":
                s[k] *= 0.5
    if "fn " in t and "let " in t:
        s["javascript"] *= 0.8
    if "package main" in t:
        s["go"] += 5
    if "using System" in t:
        s["csharp"] += 4
    return s


def ranked(text: str) -> List[Tuple[str, float]]:
    sc = score(text)
    return sorted(sc.items(), key=lambda kv: -kv[1])


def from_shebang(text: str) -> Optional[str]:
    if not text.startswith("#!"):
        return None
    first = text.split("\n", 1)[0].lower()
    if "python" in first:
        return "python"
    if "ts-node" in first or "tsx" in first:
        return "typescript"
    if "node" in first or "deno" in first or "bun" in first:
        return "javascript"
    if "php" in first:
        return "php"
    if "ruby" in first or first.endswith("/ruby"):
        return "ruby"
    if any(sh in first for sh in ("/sh", "bash", "zsh", "dash", "ksh", "env sh")):
        return "bash"
    return None


def detect(text: str, path: str = "", forced: Optional[str] = None, trial=None) -> Tuple[Optional[str], str]:
    """Return (language id or None, how it was decided)."""
    if forced:
        lid = normalize_lang(forced)
        return lid, "--lang" if lid else "unknown --lang"
    if path and path != "-":
        ext = by_extension(path)
        if ext:
            return ext, "extension"
    sb = from_shebang(text)
    if sb:
        return sb, "shebang"
    rank = ranked(text)
    best, best_score = rank[0]
    if best_score <= 0.5:
        return None, "no signal"
    contenders = [lang for lang, sc in rank[:3] if sc >= best_score * 0.6 and sc > 0]
    if trial is not None and len(contenders) > 1:
        results = []
        for lang in contenders:
            try:
                ratio = trial(lang)
            except Exception:
                continue
            results.append((ratio, -dict(rank)[lang], lang))
        if results:
            results.sort()
            return results[0][2], "content heuristics + trial parse"
    return best, "content heuristics"
