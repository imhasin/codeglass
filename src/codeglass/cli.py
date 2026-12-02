"""Command-line interface."""

from __future__ import annotations

import argparse
import os
import stat
import sys
from typing import Iterator, List, Optional, Tuple

from . import __version__
from .analyzer import DEFAULT_MAX_BYTES, Analyzer, Options
from .langs import LANGS, available, by_extension
from .model import SEVERITIES, sev_at_least
from .parsing import DEFAULT_TIMEOUT
from .render import (Style, color_default, dumps, json_document, normalize_sections, render_text, write_private)
from .textsafe import clean

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build", "target",
             ".tox", ".mypy_cache", ".pytest_cache", "bower_components", "Pods", ".idea", ".vscode", "bin", "obj"}
DEFAULT_MAX_FILES = 500

EPILOG = """\
examples:
  codeglass app.py                      explain a file (full depth: every section, annotated source, no display limits)
  curl -s http://target/ | codeglass -  explain a page from stdin (language auto-detected)
  codeglass --no-annotate app.py        drop the annotated source listing (shown by default)
  codeglass --sections security,flows src/
  codeglass --json -o report.json page.html

privacy:
  Analysis is fully offline. Nothing leaves this machine unless you pass
  --explain, which SENDS THE CODE to Anthropic's API (key from the
  ANTHROPIC_API_KEY environment variable; detected secrets are redacted).
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="codeglass",
        description="Offline code explainer: structure, behaviour, data flow, web surface and security flags for "
                    "Python, JavaScript/TypeScript, PHP, Shell, HTML/CSS, C/C++, C#, Go and Rust.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paths", nargs="*", help="files or directories to analyse; '-' reads stdin")
    p.add_argument("-l", "--lang", help="force the language (python, javascript, typescript, tsx, c, cpp, csharp, go, rust, "
                                        "html, css)")
    p.add_argument("--json", action="store_true", help="print the JSON report (shared finding schema 1.0 + 'analysis')")
    p.add_argument("-o", "--output", help="write the report to this file (created with 0600 permissions)")
    p.add_argument("-a", "--annotate", dest="annotate", action="store_true", default=True,
                   help=argparse.SUPPRESS)
    p.add_argument("--no-annotate", dest="annotate", action="store_false",
                   help="omit the annotated source listing (included by default)")
    p.add_argument("-s", "--sections", help="comma list of sections: summary,entry,structure,behaviour,flows,web,strings,"
                                            "security,notes,explain")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit with status 3 if any finding is at or above this severity")
    p.add_argument("--reveal", action="store_true", help="show detected secret values and compared literals unmasked")
    p.add_argument("--no-scansecret", action="store_true", help="use only the built-in secret rules even if "
                                                                "scansecret-core is installed")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours (also honours NO_COLOR)")
    p.add_argument("-v", "--verbose", action="store_true", default=True, help=argparse.SUPPRESS)
    p.add_argument("--brief", action="store_true",
                   help="apply per-section display limits (everything is shown by default)")
    p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="analyse at most this many bytes per file")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="parser timeout per unit in seconds")
    p.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES, help="stop after this many files in a directory walk")
    p.add_argument("--list-languages", action="store_true", help="list supported languages and exit")
    p.add_argument("--list-rules", nargs="?", const="all", metavar="LANG", help="list API rules (optionally for one language)")
    g = p.add_argument_group("optional LLM layer (OFF by default; sends code off this machine)")
    g.add_argument("--explain", action="store_true",
                   help="ALSO send the code and offline report to Anthropic's API for a prose explanation. "
                        "This uploads the code. Needs ANTHROPIC_API_KEY and 'pip install codeglass[llm]'.")
    g.add_argument("--ask", metavar="QUESTION", help="with --explain: a specific question about the code")
    g.add_argument("--model", default=None, help="with --explain: model id (default claude-opus-5-5)")
    p.add_argument("-V", "--version", action="version", version=f"codeglass {__version__}")
    return p


def iter_inputs(paths: List[str], max_files: int, errors: List[str]) -> Iterator[Tuple[str, bool]]:
    """Yield (path, follow_symlinks). Directory walks skip symlinks,
    vendored/build dirs and files without a known extension; paths given
    explicitly on the command line may be symlinks."""
    count = 0
    for p in paths:
        if p == "-":
            yield "-", True
            continue
        try:
            st = os.lstat(p)
        except OSError as e:
            errors.append(f"{p}: {e.strerror or e}")
            continue
        if stat.S_ISDIR(st.st_mode):
            for root, dirs, files in os.walk(p, followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".") and
                                 not os.path.islink(os.path.join(root, d)))
                for name in sorted(files):
                    fp = os.path.join(root, name)
                    if os.path.islink(fp) or not by_extension(name):
                        continue
                    if name.endswith((".min.js", ".map", ".bundle.js")):
                        continue
                    count += 1
                    if count > max_files:
                        errors.append(f"stopped after {max_files} files (raise --max-files)")
                        return
                    yield fp, False
        elif stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            count += 1
            yield p, True
        else:
            errors.append(f"{p}: not a regular file")


def read_input(path: str, max_bytes: int, follow: bool = True) -> bytes:
    """Read at most max_bytes+1 bytes. Opens non-blocking so a FIFO or
    device planted under a source-file name cannot hang the run, and (for
    files found by a directory walk) refuses to follow a symlink swapped in
    after the walk."""
    if path == "-":
        return sys.stdin.buffer.read(max_bytes + 1)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    if not follow:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(0, "not a regular file")
        if hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read(max_bytes + 1)
    finally:
        if fd != -1:
            os.close(fd)


def list_languages() -> str:
    av = set(available())
    lines = ["Supported languages:"]
    for lid, d in LANGS.items():
        mark = "ok" if lid in av else "grammar missing"
        lines.append(f"  {lid:<11} {d.display:<18} {' '.join(d.extensions):<60} [{mark}]")
    return "\n".join(lines) + "\n"


def list_rules(lang: str) -> str:
    from .rules import rules_for
    from .langs import normalize_lang

    langs = [l for l in ("python", "javascript", "c", "csharp", "go", "rust")]
    if lang != "all":
        lid = normalize_lang(lang)
        if lid is None:
            raise SystemExit(f"codeglass: unknown language {lang!r}")
        langs = [lid]
    out = []
    for lid in langs:
        r = rules_for(lid)
        out.append(f"== {lid}: {len(r.api)} API rules, {len(r.members)} member rules, {len(r.kv)} setting rules")
        for a in r.api:
            tag = f" sink={a.sink}" if a.sink else ""
            tag += f" source={a.source}" if a.source else ""
            tag += f" flag={a.flag}" if a.flag else ""
            tag += " sanitizer" if a.sanitizer else ""
            out.append(f"  {a.id:<28} {a.category:<12} {', '.join(a.patterns[:4])}{' …' if len(a.patterns) > 4 else ''}{tag}")
        for m in r.members:
            out.append(f"  {m.id:<28} {m.category:<12} {', '.join(m.patterns[:4])} ({m.mode})")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = build_parser()
    args = p.parse_args(argv)
    out = sys.stdout
    if args.list_languages:
        out.write(list_languages())
        return 0
    if args.list_rules:
        out.write(list_rules(args.list_rules))
        return 0
    paths = args.paths or (["-"] if not sys.stdin.isatty() else [])
    if not paths:
        p.print_usage(sys.stderr)
        sys.stderr.write("codeglass: give a file, a directory, or '-' for stdin\n")
        return 2
    if args.max_bytes <= 0 or args.timeout <= 0 or args.max_files <= 0:
        sys.stderr.write("codeglass: --max-bytes, --timeout and --max-files must be positive\n")
        return 2
    try:
        sections = normalize_sections(args.sections)
    except ValueError as e:
        sys.stderr.write(f"codeglass: {e}\n")
        return 2
    if (args.ask or args.model) and not args.explain:
        sys.stderr.write("codeglass: --ask/--model only apply together with --explain\n")
        return 2
    if args.explain:
        from .llm import WARNING

        sys.stderr.write(WARNING + "\n")
    opts = Options(lang=args.lang, timeout=args.timeout, reveal=args.reveal, use_scansecret=not args.no_scansecret,
                   max_bytes=args.max_bytes)
    analyzer = Analyzer(opts)
    errors: List[str] = []
    analyses = []
    sources = []
    for path, follow in iter_inputs(paths, args.max_files, errors):
        try:
            data = read_input(path, args.max_bytes, follow=follow)
        except OSError as e:
            errors.append(f"{path}: {e.strerror or e}")
            continue
        display = "<stdin>" if path == "-" else path
        try:
            a = analyzer.analyze(data, display)
        except RecursionError:
            errors.append(f"{display}: input too deeply nested to analyse")
            continue
        except Exception as e:  # one hostile file must not abort a directory run
            errors.append(f"{display}: internal error while analysing ({type(e).__name__}); please report it")
            continue
        if args.explain:
            from .llm import DEFAULT_MODEL, ExplainError, explain

            try:
                a.llm_explanation = explain(a, data[:args.max_bytes].decode("utf-8", "replace"),
                                            model=args.model or DEFAULT_MODEL, question=args.ask)
            except ExplainError as e:
                errors.append(f"--explain: {e}")
        analyses.append(a)
        sources.append(data[:args.max_bytes])
    if args.json:
        target = ",".join(paths) if len(paths) <= 5 else f"{len(paths)} paths"
        text = dumps(json_document(analyses, clean(target), args.min_severity)) + "\n"
    else:
        use_color = not args.no_color and not args.output and color_default(out)
        style = Style(use_color)
        parts = [render_text(a, style, sections, args.min_severity, args.annotate, src, not args.brief)
                 for a, src in zip(analyses, sources)]
        text = ("\n" + ("─" * 72) + "\n\n").join(parts)
    if args.output:
        try:
            write_private(args.output, text)
        except OSError as e:
            sys.stderr.write(f"codeglass: cannot write {clean(args.output)}: {clean(e.strerror or e)}\n")
            return 1
        sys.stderr.write(f"codeglass: report written to {clean(args.output)}\n")
    else:
        try:
            out.write(text)
            out.flush()
        except BrokenPipeError:
            try:
                sys.stdout = open(os.devnull, "w")
            except OSError:
                pass
            return 0
    for e in errors:
        sys.stderr.write(f"codeglass: {clean(e)}\n")
    if not analyses:
        return 1
    if args.fail_on and any(sev_at_least(f.severity, args.fail_on) for a in analyses for f in a.findings):
        return 3
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
