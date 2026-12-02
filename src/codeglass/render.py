"""Human-readable and JSON rendering.

Everything that came from the analysed input (code, identifiers, strings,
decoded data) is passed through ``textsafe.clean`` before it reaches the
terminal, so hostile input cannot emit escape sequences or bidi tricks.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from typing import Any, Dict, Iterable, List, Optional

from . import __version__
from .model import CATEGORY_LABELS, CATEGORY_ORDER, SINK_LABELS, SOURCE_LABELS, Analysis, Finding, sev_at_least
from .textsafe import clean, short

SCHEMA_VERSION = "1.0"
TOOL = "codeglass"
ALL_SECTIONS = ("summary", "entry", "structure", "behaviour", "flows", "web", "strings", "security", "notes", "explain")
SECTION_ALIASES = {"behavior": "behaviour", "behaviors": "behaviour", "behaviours": "behaviour", "entries": "entry",
                   "outline": "entry", "findings": "security", "flow": "flows", "string": "strings", "llm": "explain"}

SEV_COLOR = {"critical": "1;97;41", "high": "1;31", "medium": "33", "low": "36", "info": "2"}


class Style:
    def __init__(self, enabled: bool):
        self.on = enabled

    def c(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.on else text

    def h1(self, t: str) -> str:
        return self.c("1;4", t)

    def h2(self, t: str) -> str:
        return self.c("1", t)

    def dim(self, t: str) -> str:
        return self.c("2", t)

    def sev(self, s: str) -> str:
        return self.c(SEV_COLOR.get(s, "0"), s.upper())


def color_default(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    try:
        return stream.isatty()
    except (AttributeError, ValueError):
        return False


def normalize_sections(spec: Optional[str]) -> List[str]:
    if not spec:
        return list(ALL_SECTIONS)
    out = []
    for part in spec.split(","):
        p = part.strip().lower()
        p = SECTION_ALIASES.get(p, p)
        if p in ALL_SECTIONS and p not in out:
            out.append(p)
        elif p:
            raise ValueError(f"unknown section {part.strip()!r} (choose from {', '.join(ALL_SECTIONS)})")
    return out


def _w(lines: List[str], text: str = "") -> None:
    lines.append(text)


def render_text(a: Analysis, style: Style, sections: List[str], min_severity: str = "info", annotate: bool = False,
                source: Optional[bytes] = None, verbose: bool = False) -> str:
    L: List[str] = []
    S = style
    head = f"{clean(a.path)} — {a.language_display}"
    _w(L, S.h1(head))
    meta = f"{a.lines} lines, {a.size} bytes, language by {a.detected_by}, parse {a.quality.status}"
    if a.quality.error_nodes:
        meta += f" ({a.quality.error_nodes} syntax error region(s)"
        if a.quality.recovered_calls:
            meta += f", {a.quality.recovered_calls} call(s) recovered from broken code"
        meta += ")"
    _w(L, S.dim(meta))
    _w(L)

    if "summary" in sections and a.summary:
        _w(L, S.h2("Summary"))
        for k in a.archetypes:
            _w(L, f"  • Looks like: {clean(k.get('kind', ''))}" + (f" [{clean(k['unit'])}]" if k.get("unit") not in (None, "main") else ""))
        for s in a.summary:
            _w(L, f"  • {clean(s)}")
        _w(L)

    if "entry" in sections and (a.entry_points or a.outline):
        _w(L, S.h2("Entry points"))
        for e in a.entry_points:
            _w(L, f"  ▸ {clean(e)}")
        if a.outline:
            _w(L, "")
            _w(L, "  Execution outline (local call tree):")
            for o in a.outline:
                _w(L, "    " + clean(o))
        _w(L)

    if "structure" in sections:
        _structure(L, a, S, verbose)

    if "behaviour" in sections and a.tags:
        _w(L, S.h2("What the code does (by category)"))
        by: Dict[str, list] = {}
        for t in a.tags:
            by.setdefault(t.category, []).append(t)
        for cat in sorted(by, key=lambda c: CATEGORY_ORDER.index(c) if c in CATEGORY_ORDER else 999):
            _w(L, f"  {S.c('1;36', CATEGORY_LABELS.get(cat, cat))}")
            for t in by[cat][:60 if not verbose else 10_000]:
                extra = ""
                if t.source:
                    extra = S.c("35", f"  ⇐ source: {SOURCE_LABELS.get(t.source, t.source)}")
                if t.sink:
                    extra += S.c("33", f"  ⇒ sink: {SINK_LABELS.get(t.sink, t.sink)}")
                fn = f" in {clean(t.function)}" if t.function and t.function != "<module>" else ""
                _w(L, f"    L{t.line:<5} {clean(t.api)} — {clean(t.description)}{fn}{extra}")
                if t.note and (verbose or t.sink):
                    _w(L, S.dim(f"           note: {clean(t.note)}"))
            if len(by[cat]) > 60 and not verbose:
                _w(L, S.dim(f"    … {len(by[cat]) - 60} more (use --verbose)"))
        _w(L)

    if "flows" in sections and a.flows:
        _w(L, S.h2("Data flows (untrusted input → sensitive operation)"))
        for fl in a.flows:
            src = SOURCE_LABELS.get(fl.source_kind, fl.source_kind)
            snk = SINK_LABELS.get(fl.sink_kind, fl.sink_kind)
            conf = f"confidence {fl.confidence:.2f}"
            _w(L, f"  {S.c('1', src)} → {S.c('1;33', snk)}  {S.dim(conf)}" + (f"  {S.dim('in ' + clean(fl.function))}" if fl.function else ""))
            for st in fl.path:
                _w(L, f"      L{st.line:<5} {clean(st.label)}")
        _w(L)

    if "web" in sections and (a.web or a.routes):
        _web(L, a, S)

    if "strings" in sections and (a.strings or a.comments):
        _w(L, S.h2("Strings, decoded data and comments"))
        order = ("flag", "decoded", "encoded", "jwt", "url", "endpoint", "ip", "email", "path", "hash", "sql", "command")
        by2: Dict[str, list] = {}
        for s in a.strings:
            by2.setdefault(s.kind, []).append(s)
        for k in sorted(by2, key=lambda x: order.index(x) if x in order else 99):
            _w(L, f"  {S.c('1;36', k)}")
            limit = 40 if not verbose else 10_000
            for s in by2[k][:limit]:
                note = S.dim(f"  — {clean(s.note)}") if s.note else ""
                _w(L, f"    L{s.line:<5} {clean(s.value)}{note}")
            if len(by2[k]) > limit:
                _w(L, S.dim(f"    … {len(by2[k]) - limit} more"))
        if a.comments:
            _w(L, f"  {S.c('1;36', 'comments worth reading')}")
            for c in a.comments[:60 if not verbose else 10_000]:
                _w(L, f"    L{c.line:<5} {clean(c.value)}" + (S.dim(f"  — {clean(c.note)}") if c.note else ""))
        _w(L)

    if "security" in sections:
        fs = [f for f in a.findings if sev_at_least(f.severity, min_severity)]
        _w(L, S.h2(f"Security flags ({len(fs)})"))
        if not fs:
            _w(L, S.dim("  none at or above " + min_severity))
        for f in fs:
            _w(L, f"  [{S.sev(f.severity)}] L{f.line}: {clean(f.title)}  {S.dim(f'({f.confidence:.2f})')}")
            if f.evidence:
                _w(L, S.dim(f"      │ {clean(f.evidence)}"))
            if f.description:
                _w(L, f"      {clean(f.description)}")
            if f.recommendation:
                _w(L, S.c("32", f"      Fix: {clean(f.recommendation)}"))
        _w(L)

    if "explain" in sections and a.llm_explanation:
        _w(L, S.h2("LLM explanation (--explain; generated off-machine, may be wrong)"))
        for line in clean(a.llm_explanation, keep_newlines=True).split("\n"):
            _w(L, "  " + line)
        _w(L)

    if "notes" in sections and (a.notes or a.embedded):
        _w(L, S.h2("Notes"))
        for e in a.embedded:
            _w(L, f"  • analysed embedded unit: {clean(e)}")
        for n in a.notes:
            _w(L, f"  • {clean(n)}")
        _w(L)

    if annotate and source is not None:
        _annotated(L, a, S, source)
    return "\n".join(L).rstrip() + "\n"


def _structure(L: List[str], a: Analysis, S: Style, verbose: bool) -> None:
    if not (a.imports or a.classes or a.functions):
        return
    _w(L, S.h2("Structure"))
    if a.imports:
        _w(L, "  Imports:")
        for i in a.imports[:80 if not verbose else 10_000]:
            names = f" ({', '.join(clean(n) for n in i.names[:8])})" if i.names else ""
            alias = f" as {clean(i.alias)}" if i.alias else ""
            note = S.dim(f"  — {clean(i.note)}") if i.note else ""
            _w(L, f"    L{i.line:<5} {clean(i.module)}{names}{alias}{note}")
    if a.classes:
        _w(L, "  Types:")
        for c in a.classes[:80 if not verbose else 10_000]:
            bases = f" : {', '.join(clean(b) for b in c.bases[:6])}" if c.bases else ""
            meth = f"  methods: {', '.join(clean(m) for m in c.methods[:12])}" if c.methods else ""
            _w(L, f"    L{c.line:<5} {c.kind} {clean(c.name)}{bases}{S.dim(meth)}")
    fns = [f for f in a.functions if verbose or not f.name.startswith("<") or f.summary not in ("", "no notable API use")]
    if fns:
        _w(L, "  Functions:")
        for f in fns[:150 if not verbose else 10_000]:
            params = ", ".join(clean(p.name) + (S.c("35", f"⇐{p.source}") if p.source else "") for p in f.params[:10])
            flags = []
            if f.is_entry:
                flags.append("entry")
            if f.recursive:
                flags.append("recursive")
            fl = S.c("1;32", f" [{', '.join(flags)}]") if flags else ""
            _w(L, f"    L{f.line:<5} {clean(f.qualname)}({params}){fl}")
            if f.summary:
                _w(L, S.dim(f"           {clean(f.summary)}"))
        if len(fns) > 150 and not verbose:
            _w(L, S.dim(f"    … {len(fns) - 150} more (use --verbose)"))
    _w(L)


def _web(L: List[str], a: Analysis, S: Style) -> None:
    w = a.web
    _w(L, S.h2("Web surface"))
    if a.routes:
        _w(L, "  Routes:")
        for r in a.routes[:200]:
            ps = f"  params: {', '.join(clean(p) for p in r.params)}" if r.params else ""
            _w(L, f"    L{r.line:<5} {clean(r.method):<7} {clean(r.path)} → {clean(r.handler)}{S.dim(ps)}")
    if w.get("inputs"):
        _w(L, "  Request / user inputs read:")
        for i in w["inputs"][:80]:
            key = f"[{clean(i['key'])!r}]" if i.get("key") else ""
            _w(L, f"    L{i['line']:<5} {clean(i['expr'])}{key}  {S.dim(clean(SOURCE_LABELS.get(i['source'], i['source'])))}")
    if w.get("forms"):
        _w(L, "  Forms:")
        for fm in w["forms"]:
            _w(L, f"    L{fm['line']:<5} {fm['method']} {clean(fm['action'])}" + (f" (id={clean(fm['id'])})" if fm.get("id") else ""))
            for fld in fm.get("fields", [])[:30]:
                val = f" = {clean(fld['value'])!r}" if fld.get("value") else ""
                _w(L, f"             - {clean(fld['tag'])}[{clean(fld['type'])}] {clean(fld.get('name') or '?')}{val}")
    if w.get("hidden_inputs"):
        _w(L, "  Hidden inputs (client-controlled, often trusted by mistake):")
        for h in w["hidden_inputs"][:60]:
            _w(L, f"    L{h['line']:<5} {clean(h.get('name') or '?')} = {clean(h.get('value') or '')!r}")
    if w.get("requests"):
        _w(L, "  Outbound requests:")
        for r in w["requests"][:80]:
            m = f"{r['method']} " if r.get("method") else ""
            tgt = clean(r.get("target") or "(dynamic)")
            _w(L, f"    L{r['line']:<5} {clean(r['api'])}: {m}{tgt}" + (S.dim("  (built at runtime)") if r.get("dynamic") else ""))
    if w.get("scripts"):
        _w(L, "  Scripts:")
        for s in w["scripts"][:60]:
            if s.get("src"):
                _w(L, f"    L{s['line']:<5} external {clean(s['src'])}" + ("" if s.get("integrity") else S.dim("  (no SRI integrity)")))
            else:
                _w(L, f"    L{s['line']:<5} inline {clean(s.get('type') or 'javascript')} ({s.get('bytes', 0)} bytes)")
    if w.get("event_handlers") or w.get("inline_handlers"):
        _w(L, "  Event handlers:")
        for e in w.get("event_handlers", [])[:60]:
            h = f" → {clean(e['handler'])}" if e.get("handler") else ""
            _w(L, f"    L{e['line']:<5} {clean(e['target'])} on '{clean(e['event'])}'{h}")
        for e in w.get("inline_handlers", [])[:60]:
            _w(L, f"    L{e['line']:<5} <{clean(e['tag'])} on{clean(e['event'])}=\"{clean(e['code'])}\">")
    if w.get("message_listeners"):
        _w(L, "  postMessage listeners:")
        for m in w["message_listeners"]:
            chk = "checks event.origin" if m.get("checks_origin") else S.c("33", "NO origin check")
            _w(L, f"    L{m['line']:<5} {clean(m['function'])} — {chk}")
    if w.get("dom_sinks"):
        _w(L, "  DOM write sinks used:")
        for d in w["dom_sinks"][:60]:
            _w(L, f"    L{d['line']:<5} {clean(d['sink'])} ({clean(d['kind'])})")
    if w.get("storage"):
        _w(L, "  Cookies / storage:")
        for s in w["storage"][:40]:
            _w(L, f"    L{s['line']:<5} {clean(s['api'])}" + (f"({clean(s['key'])!r})" if s.get("key") else ""))
    for key, title in (("links", "Links"), ("iframes", "Iframes"), ("meta", "Meta tags"), ("hidden_elements", "Hidden elements")):
        if w.get(key):
            _w(L, f"  {title}:")
            for it in w[key][:40]:
                desc = " ".join(f"{k}={clean(v)!r}" for k, v in it.items() if k not in ("line",) and v not in (None, ""))
                _w(L, f"    L{it['line']:<5} {desc}")
    if w.get("server_templates"):
        _w(L, "  Server-side template syntax: " + ", ".join(clean(t) for t in w["server_templates"]))
    css = w.get("css")
    if css:
        _w(L, "  CSS:")
        for k, title in (("imports", "@import"), ("urls", "url()"), ("hidden_rules", "hides elements"),
                         ("exfil_patterns", "attribute selector + url()"), ("content_strings", "content:")):
            for it in css.get(k, [])[:30]:
                val = it.get("target") or it.get("url") or it.get("selector") or ""
                extra = f" {clean(it['value'])}" if it.get("value") else ""
                _w(L, f"    L{it['line']:<5} {title}: {clean(val)}{extra}")
    _w(L)


def _annotated(L: List[str], a: Analysis, S: Style, source: bytes, max_lines: int = 20000) -> None:
    notes: Dict[int, List[str]] = {}

    def add(line: int, text: str) -> None:
        lst = notes.setdefault(line, [])
        if text not in lst and len(lst) < 8:
            lst.append(text)

    for f in a.functions:
        if f.summary and f.summary != "no notable API use":
            add(f.line, S.c("1;32", f"ƒ {clean(f.qualname)}: {clean(f.summary)}"))
    for t in a.tags:
        add(t.line, S.c("36", f"{t.category}: {clean(t.api)} — {clean(t.description)}"))
    for fl in a.flows:
        add(fl.sink_line, S.c("1;33", f"⚠ {SOURCE_LABELS.get(fl.source_kind, fl.source_kind)} from L{fl.source_line} "
                                       f"reaches {SINK_LABELS.get(fl.sink_kind, fl.sink_kind)}"))
    for f in a.findings:
        if not f.finding_type.startswith("taint-"):
            add(f.line, S.c(SEV_COLOR.get(f.severity, "0"), f"[{f.severity}] {clean(f.title)}"))
    for s in a.strings:
        if s.kind in ("decoded", "encoded", "jwt", "flag"):
            add(s.line, S.c("35", f"{s.kind}: {short(s.note or s.value, 140)}"))
    _w(L, S.h2("Annotated source"))
    text = source.decode("utf-8", "replace").split("\n")
    width = len(str(len(text)))
    for i, line in enumerate(text[:max_lines], 1):
        code = clean(line.replace("\t", "    "))
        if len(code) > 240:
            code = code[:239] + "…"
        _w(L, f"{S.dim(str(i).rjust(width))} │ {code}")
        for n in notes.get(i, []):
            _w(L, f"{' ' * width} │   {S.dim('╰─')} {n}")
    if len(text) > max_lines:
        _w(L, S.dim(f"… {len(text) - max_lines} more lines not shown"))


# ---------------------------------------------------------------------- JSON
def now_iso() -> str:
    import time

    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def findings_schema(analyses: Iterable[Analysis], target: str, timestamp: str, min_severity: str = "info") -> List[dict]:
    out = []
    for a in analyses:
        for f in a.findings:
            if sev_at_least(f.severity, min_severity):
                out.append(f.to_schema(target, timestamp))
    return out


def json_document(analyses: List[Analysis], target: str, min_severity: str = "info") -> dict:
    ts = now_iso()
    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL,
        "tool_version": __version__,
        "target": target,
        "generated_at": ts,
        "findings": findings_schema(analyses, "", ts, min_severity),
        "analysis": [a.to_dict() for a in analyses],
    }
    return doc


def dumps(doc: dict) -> str:
    # ensure_ascii keeps control/bidi characters escaped in the JSON text itself
    return json.dumps(doc, indent=2, ensure_ascii=True, default=str)


def write_private(path: str, text: str) -> None:
    """Write a report readable only by the current user, without following a
    symlink planted at the destination."""
    flags = (os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags, 0o600)
    try:
        # Refuse FIFOs, devices and sockets: a FIFO at the destination would
        # otherwise hang the run, and a device could be clobbered.
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"refusing to write report to non-regular file: {path}")
        os.ftruncate(fd, 0)
        if hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(text)
    finally:
        if fd != -1:
            os.close(fd)
