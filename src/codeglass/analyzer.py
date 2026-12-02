"""Orchestration: bytes in, one ``Analysis`` out.

Pipeline per code unit: detect language -> parse (with timeout) -> extract
-> routes -> taint -> tags -> strings/decoding -> secrets -> web facts ->
call graph / summaries / outline -> security findings -> summary.

HTML documents are analysed as markup, and every embedded unit (``<script>``
blocks, inline ``on*`` handlers, ``javascript:`` URLs, ``<style>`` blocks)
is analysed with its real line numbers and merged into the same report.
"""

from __future__ import annotations

import html as _html
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from . import explain
from .detect import detect
from .extract import Extractor
from .langs import LANGS, get_spec
from .langs.base import FileCtx
from .model import Analysis, ParseQuality, StringFact, Tag, max_sev
from .parsing import DEFAULT_TIMEOUT, parse
from .rules import rules_for
from .secrets import SecretScanner
from .security import SecurityAnalyzer
from .strings import StringCollector, decode_call, scan_text_lexically
from .taint import run_taint
from .textsafe import clean, short
from .web import analyse_css, analyse_html, code_web_facts, find_routes

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
MAX_EMBEDDED_UNITS = 200


@dataclass
class Options:
    lang: Optional[str] = None
    timeout: float = DEFAULT_TIMEOUT
    reveal: bool = False
    use_scansecret: bool = True
    max_bytes: int = DEFAULT_MAX_BYTES


@dataclass
class UnitResult:
    ex: Optional[Extractor]
    tags: List[Tag]
    flows: list
    findings: list
    strings: StringCollector
    web: Dict[str, Any]
    routes: list
    graph: Dict[str, List[str]]
    entries: List[str]
    outline: List[str]
    quality: ParseQuality
    notes: List[str]


def is_binary(data: bytes) -> bool:
    head = data[:8192]
    if b"\x00" in head:
        # UTF-16 text has NULs too: treat a BOM'd file as text
        return not head.startswith((b"\xff\xfe", b"\xfe\xff"))
    return False


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8", "replace")


def build_tags(ex: Extractor) -> List[Tag]:
    out: List[Tag] = []
    seen = set()
    for cs in ex.calls:
        for h in cs.hits:
            if h.sanitizer and not h.sink and not h.source:
                continue
            k = (h.rule.id, cs.line)
            if k in seen:
                continue
            seen.add(k)
            out.append(Tag(rule_id=h.rule.id, category=h.category, api=short(cs.name, 80), description=h.desc, line=cs.line,
                           function=cs.fn.qualname, note=h.note, confidence=round(h.confidence, 2),
                           evidence=ex.ctx.line_text(cs.line), sink=h.sink, source=h.source))
    for m in ex.members:
        for h in m.hits:
            k = (h.rule.id, m.line)
            if k in seen:
                continue
            seen.add(k)
            out.append(Tag(rule_id=h.rule.id, category=h.category, api=short(m.dotted, 80) + (" (write)" if m.write else ""),
                           description=h.desc, line=m.line, function=m.fn.qualname, note=h.note,
                           confidence=round(h.confidence, 2), evidence=ex.ctx.line_text(m.line), sink=h.sink, source=h.source))
    for t in ex.extra_tags:
        k = (t.rule_id, t.line)
        if k not in seen:
            seen.add(k)
            out.append(t)
    out.sort(key=lambda t: (t.line, t.rule_id))
    return out


def _lexical(text: str, coll: StringCollector) -> None:
    scan_text_lexically(text, coll)


def _binary_strings(data: bytes, coll: StringCollector, min_len: int = 6) -> None:
    run = bytearray()
    line = 1
    for b in data[:16 * 1024 * 1024]:
        if 32 <= b < 127:
            run.append(b)
            continue
        if len(run) >= min_len:
            coll.literal(run.decode("ascii"), line)
        run.clear()
        if b == 10:
            line += 1
    if len(run) >= min_len:
        coll.literal(run.decode("ascii"), line)


class Analyzer:
    def __init__(self, opts: Optional[Options] = None):
        self.opts = opts or Options()

    # ------------------------------------------------------------------ public
    def analyze(self, data: bytes, path: str = "-") -> Analysis:
        opts = self.opts
        notes: List[str] = []
        size = len(data)
        if size > opts.max_bytes:
            notes.append(f"input is {size} bytes; only the first {opts.max_bytes} bytes were analysed (--max-bytes)")
            data = data[:opts.max_bytes]
        if is_binary(data):
            a = Analysis(path=path, language="binary", language_display="binary data", detected_by="NUL bytes",
                         lines=data.count(b"\n") + 1, size=size)
            coll = StringCollector()
            _binary_strings(data, coll)
            a.strings = coll.facts
            sc = SecretScanner(reveal=opts.reveal, use_scansecret=False)
            sc.scan_text("\n".join(f.value for f in coll.facts), path, [f.value for f in coll.facts])
            a.notes = notes + ["binary input: only printable strings were extracted (this tool explains source code)"]
            a.summary = [f"Binary data ({size} bytes); {len(coll.facts)} interesting printable strings."]
            return a
        text = _decode(data)
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            data = text.encode("utf-8")
        if data.startswith(b"\xef\xbb\xbf"):
            data = data[3:]
            text = text.lstrip("﻿")

        def trial(lang_id: str) -> float:
            if get_spec(lang_id) is None and lang_id not in ("html", "css"):
                return 1.0
            pr = parse(data[:200_000], lang_id, timeout=min(2.0, opts.timeout))
            if pr.timed_out or pr.root is None:
                return 1.0
            ctx = FileCtx(data[:200_000])
            err = 0
            stack = [pr.root]
            seen = 0
            while stack and seen < 200_000:
                n = stack.pop()
                seen += 1
                if n.type == "ERROR" or n.is_missing:
                    err += max(1, n.end_byte - n.start_byte) if n.type == "ERROR" else 1
                    continue
                if n.has_error:
                    stack.extend(n.children)
            return err / max(1, len(ctx.src))

        lang, how = detect(text, path, opts.lang, trial=trial)
        if opts.lang and lang is None:
            notes.append(f"unknown --lang {clean(opts.lang)!r}; falling back to content detection")
            lang, how = detect(text, path, None, trial=trial)
        if lang == "php" and text.lstrip()[:1] != "<":
            # a PHP fragment that begins in PHP mode (no leading <?php, common in
            # writeups and included files). tree-sitter-php assumes a file starts
            # in HTML, so the leading code would be swallowed as text. Prepend an
            # opening tag on line 1 (column-only shift) so it parses as PHP.
            data = b"<?php " + data
            text = "<?php " + text
            lines = text.split("\n")
        lines = text.split("\n")
        a = Analysis(path=path, language=lang or "unknown", language_display=LANGS[lang].display if lang else "unknown",
                     detected_by=how, lines=len(lines), size=size)
        secrets = SecretScanner(reveal=opts.reveal, use_scansecret=opts.use_scansecret)
        secrets.scan_text(text, path if path != "-" else "stdin.txt", lines)
        if lang is None:
            coll = StringCollector()
            _lexical(text, coll)
            a.strings = coll.facts
            notes.append("language not recognised: only strings, comments-free lexical scan and secrets were checked "
                         "(use --lang to force one)")
            sa = SecurityAnalyzer(_null_extractor(data), [], None, reveal=opts.reveal, path=path)
            a.findings = sa.run_document(secrets.hits)
            a.notes = notes
            a.summary = explain.summary_lines(a)
            a.secret_raw = secrets.raw_values()  # type: ignore[attr-defined]
            return a
        if lang == "html":
            self._html(a, data, text, lines, secrets, notes)
        elif lang == "css":
            self._css(a, data, lines, secrets, notes)
        else:
            unit = self._unit(data, lang, FileCtx(data), secrets)
            self._merge(a, unit, first=True)
            notes += unit.notes
            self._finish_doc(a, data, secrets)
        a.notes = notes + a.notes
        a.summary = explain.summary_lines(a)
        a.secret_raw = secrets.raw_values() + list(secrets.extra_sensitive)  # type: ignore[attr-defined]  # memory only
        if not opts.reveal:
            mask_report(a, a.secret_raw)  # type: ignore[attr-defined]
        a.secret_engine = secrets.engine_used  # type: ignore[attr-defined]
        return a

    # ------------------------------------------------------------------ one code unit
    def _unit(self, src: bytes, lang: str, ctx: FileCtx, secrets: SecretScanner, label: str = "") -> UnitResult:
        opts = self.opts
        notes: List[str] = []
        coll = StringCollector()
        spec = get_spec(lang)
        pr = parse(src, lang, timeout=opts.timeout)
        if pr.timed_out or pr.root is None or spec is None:
            q = ParseQuality(timed_out=bool(pr.timed_out))
            _lexical(src.decode("utf-8", "replace"), coll)
            if pr.timed_out:
                notes.append(f"{label or 'parse'}: parser timed out after {opts.timeout}s; fell back to a lexical scan "
                             f"(raise --timeout for very large or deeply nested input)")
            else:
                notes.append(f"{label or 'parse'}: the parser could not process this input; fell back to a lexical scan")
            if ctx.line_offset:
                for f in coll.facts:
                    f.line += ctx.line_offset
            return UnitResult(None, [], [], [], coll, {}, [], {}, [], [], q, notes)
        ex = Extractor(spec, rules_for(lang), ctx)
        ex.run(pr.root)
        ex.quality.timed_out = False
        if ex.quality.error_ratio >= 0.5:
            # mostly unparseable: literals inside ERROR regions are not string nodes, so scan lexically too
            _lexical(src.decode("utf-8", "replace"), coll)
            if ctx.line_offset:
                for f in coll.facts:
                    f.line += ctx.line_offset
            notes.append(f"{label or 'parse'}: most of the input did not parse as {lang}; strings were also "
                         f"collected lexically (is --lang right?)")
        if ex.truncated:
            notes.append(f"{label or 'analysis'}: very large input; some nodes/calls beyond the safety limits were skipped")
        routes = find_routes(ex)
        flows, eng = run_taint(ex)
        if eng.exhausted:
            notes.append(f"{label or 'taint'}: data-flow analysis hit its work budget; flows may be incomplete")
        tags = build_tags(ex)
        # strings, comments, decoded constants
        for s in ex.strings:
            if s.value:
                coll.literal(s.value, s.line)
        for text, line in ex.comments:
            coll.comment(text, line)
        for cs in ex.calls:
            if not cs.raw:
                continue
            tail = cs.raw.split(".")[-1]
            if tail in ("atob", "b64decode", "urlsafe_b64decode", "standard_b64decode", "decodebytes", "FromBase64String",
                        "DecodeString", "unhexlify", "a2b_hex", "fromhex", "unquote", "unquote_plus", "decodeURIComponent",
                        "decodeURI", "unescape", "UrlDecode", "QueryUnescape", "PathUnescape", "fromCharCode",
                        "fromCodePoint", "from"):
                args = [ex._literal(x) for x in cs.args[:4096]]
                texts = [ex.ctx.text(x, 40) for x in cs.args[:4096]]
                res = decode_call(cs.raw, args, texts)
                if res is not None:
                    enc, val = res
                    coll.add("decoded", val, cs.line, f"{cs.raw}(…) with constant input ({enc}) evaluates to this")
                    coll.literal(val, cs.line)
        # secrets in key/value literals
        for key, vnode, line, _fn in ex.kvs:
            lit = ex._literal(vnode)
            if lit is not None:
                secrets.scan_kv(key, lit, line, ex.ctx.line_text(line, 400))
        web = code_web_facts(ex)
        graph = explain.build_call_graph(ex)
        explain.function_summaries(ex, tags, flows, graph)
        entries = explain.detect_entries(ex)
        outline = explain.execution_outline(ex, graph)
        sa = SecurityAnalyzer(ex, flows, eng, reveal=opts.reveal, path="")
        findings = sa.run(web)
        secrets.extra_sensitive.extend(sa.sensitive)
        return UnitResult(ex, tags, flows, findings, coll, web, routes, graph, entries, outline, ex.quality, notes)

    def _merge(self, a: Analysis, u: UnitResult, first: bool = False, label: str = "") -> None:
        ex = u.ex
        if ex is not None:
            a.imports += ex.imports
            a.functions += ex.functions
            a.classes += ex.classes
        for k, v in u.graph.items():
            lst = a.call_graph.setdefault(k, [])
            for x in v:
                if x not in lst:
                    lst.append(x)
        a.tags += u.tags
        a.flows += u.flows
        a.findings += u.findings
        a.routes += u.routes
        if label.startswith(("inline ", "javascript:")):
            a.entry_points += [f"{label}: runs when the user triggers it"] if u.ex is not None else []
        else:
            a.entry_points += [f"{label}: {e}" if label else e for e in u.entries]
        if u.outline:
            if label:
                a.outline.append(f"[{label}]")
            a.outline += u.outline
        q = a.quality
        uq = u.quality
        q.error_nodes += uq.error_nodes
        q.missing_nodes += uq.missing_nodes
        q.recovered_calls += uq.recovered_calls
        q.timed_out = q.timed_out or uq.timed_out
        q.truncated = q.truncated or uq.truncated
        q.error_lines = (q.error_lines + uq.error_lines)[:50]
        q.error_ratio = max(q.error_ratio, uq.error_ratio)
        existing = {(s.kind, s.value, s.line) for s in a.strings}
        for s in u.strings.facts:
            if (s.kind, s.value, s.line) not in existing:
                (a.comments if s.kind == "comment" else a.strings).append(s)
        for k, v in u.web.items():
            a.web.setdefault(k, [])
            a.web[k] += v
        if ex is not None:
            a.trust_boundaries = _merge_tb(a.trust_boundaries, explain.trust_boundaries(ex, u.tags, u.flows, u.web))
            kinds = explain.program_kind(ex, u.routes, u.tags, u.web, ex.spec.name)
            if label:  # embedded <script>/handler units only tell us the page runs browser code
                kinds = [k for k in kinds if k.startswith("browser-side")]
            for k in kinds:
                if not any(k == x.get("kind") for x in a.archetypes):
                    a.archetypes.append({"kind": k, "unit": "page" if label else "main"})

    # ------------------------------------------------------------------ HTML / CSS
    def _html(self, a: Analysis, data: bytes, text: str, lines: List[str], secrets: SecretScanner, notes: List[str]) -> None:
        opts = self.opts
        pr = parse(data, "html", timeout=opts.timeout)
        coll = StringCollector()
        if pr.timed_out or pr.root is None:
            a.quality.timed_out = True
            _lexical(text, coll)
            a.strings = coll.facts
            notes.append("HTML parser timed out; fell back to a lexical scan")
            self._finish_doc(a, data, secrets)
            return
        ctx = FileCtx(data)
        facts = analyse_html(pr.root, ctx)
        a.web.update(facts.to_dict())
        bits = []
        if facts.forms:
            bits.append(f"{len(facts.forms)} form{'s' if len(facts.forms) != 1 else ''}")
        n_scripts = len([c for c in facts.code if c.kind == "script"])
        if n_scripts:
            bits.append(f"{n_scripts} inline script{'s' if n_scripts != 1 else ''}")
        ext = len([s for s in facts.scripts if s.get("src")])
        if ext:
            bits.append(f"{ext} external script{'s' if ext != 1 else ''}")
        a.archetypes.append({"kind": "HTML page" + (f" ({', '.join(bits)})" if bits else ""), "unit": "main"})
        if facts.templates:
            notes.append("server-side template syntax present (" + ", ".join(facts.templates) +
                         "): only the HTML/JS parts are analysed, not the server-side code")
        for t, line in facts.comments:
            coll.comment(t, line)
            for val in t.split():
                if len(val) >= 16:
                    coll.literal(val.strip("<>!-"), line)
        for val, line in facts.attr_values:
            coll.literal(val, line)
        for val, line in facts.text_values:
            if len(val) < 400:
                coll.literal(val, line)
        for fld in facts.hidden_inputs:
            if fld.get("name"):
                secrets.scan_kv(fld["name"], fld.get("value") or None, fld["line"], lines[fld["line"] - 1]
                                if 0 < fld["line"] <= len(lines) else "")
        a.strings += [f for f in coll.facts if f.kind != "comment"]
        a.comments += [f for f in coll.facts if f.kind == "comment"]
        # HTML comments are always worth showing on a web page
        shown = {c.line for c in a.comments}
        for t, line in facts.comments:
            if line not in shown:
                a.comments.append(StringFact("comment", short(clean(t.replace("<!--", "").replace("-->", "").strip()), 300),
                                             line, "HTML comment"))
        q_err = 0
        stack = [pr.root]
        while stack:
            n = stack.pop()
            if n.type == "ERROR":
                q_err += 1
            elif n.has_error:
                stack.extend(n.children)
        a.quality.error_nodes += q_err
        units = 0
        for code in facts.code:
            if units >= MAX_EMBEDDED_UNITS:
                notes.append(f"more than {MAX_EMBEDDED_UNITS} embedded scripts/handlers; the rest were skipped")
                break
            units += 1
            src = code.code
            if code.kind in ("handler", "javascript-url") and b"&" in src:
                src = _html.unescape(src.decode("utf-8", "replace")).encode("utf-8")
            if code.kind == "javascript-url" and b"%" in src:
                import urllib.parse

                src = urllib.parse.unquote(src.decode("utf-8", "replace")).encode("utf-8")
            uctx = FileCtx(src, line_offset=code.line - 1, parent_lines=ctx.lines)
            if code.lang in ("javascript", "typescript"):
                u = self._unit(src, code.lang, uctx, secrets, label=code.label)
                self._merge(a, u, label=code.label)
                notes += u.notes
                nlines = src.count(b"\n") + 1
                a.embedded.append(f"{code.label} ({code.lang}, {nlines} lines)")
            elif code.lang == "css":
                cpr = parse(src, "css", timeout=opts.timeout)
                if cpr.root is not None and not cpr.timed_out:
                    css = analyse_css(cpr.root, uctx)
                    if css:
                        a.web.setdefault("css", {})
                        for k, v in css.items():
                            a.web["css"].setdefault(k, [])
                            a.web["css"][k] += v
                a.embedded.append(f"{code.label} (css)")
            else:
                c2 = StringCollector()
                _lexical(src.decode("utf-8", "replace"), c2)
                for f in c2.facts:
                    f.line += code.line - 1
                a.strings += c2.facts
                a.embedded.append(f"{code.label} ({code.lang}: strings only)")
        a.language_display = "HTML" + (f" + {len([e for e in a.embedded if 'javascript' in e])} script unit(s)"
                                       if a.embedded else "")
        self._finish_doc(a, data, secrets)
        if a.web.get("css", {}).get("exfil_patterns"):
            for p in a.web["css"]["exfil_patterns"]:
                self._css_exfil_finding(a, ctx, p)

    def _css(self, a: Analysis, data: bytes, lines: List[str], secrets: SecretScanner, notes: List[str]) -> None:
        pr = parse(data, "css", timeout=self.opts.timeout)
        ctx = FileCtx(data)
        coll = StringCollector()
        if pr.root is None or pr.timed_out:
            a.quality.timed_out = True
            _lexical(data.decode("utf-8", "replace"), coll)
            notes.append("CSS parser timed out; fell back to a lexical scan")
        else:
            css = analyse_css(pr.root, ctx)
            if css:
                a.web["css"] = css
            stack = [pr.root]
            while stack:
                n = stack.pop()
                if n.type == "comment":
                    coll.comment(ctx.text(n, 4000), ctx.line(n))
                elif n.type in ("string_value", "plain_value") and n.end_byte - n.start_byte >= 8:
                    coll.literal(ctx.text(n, 4000).strip("'\""), ctx.line(n))
                if n.type == "ERROR":
                    a.quality.error_nodes += 1
                stack.extend(n.children)
            for p in css.get("exfil_patterns", []):
                self._css_exfil_finding(a, ctx, p)
        a.strings += [f for f in coll.facts if f.kind != "comment"]
        a.comments += [f for f in coll.facts if f.kind == "comment"]
        self._finish_doc(a, data, secrets)

    def _css_exfil_finding(self, a: Analysis, ctx: FileCtx, p: Dict[str, Any]) -> None:
        from .model import Finding

        a.findings.append(Finding(
            finding_type="css-attribute-exfil", title="CSS attribute selector loads a URL", severity="medium",
            line=p["line"], category="dom-sink", evidence=ctx.line_text(p["line"], 200), file=a.path,
            description=f"The rule '{p['selector']}' fetches a URL only when an attribute matches a prefix/suffix/substring, "
                        f"a pattern used to leak attribute values (such as CSRF tokens) through CSS.",
            recommendation="Do not let untrusted input inject CSS; use a strict Content-Security-Policy (style-src, img-src).",
            confidence=0.7))

    def _finish_doc(self, a: Analysis, data: bytes, secrets: SecretScanner) -> None:
        sa = SecurityAnalyzer(_null_extractor(data), [], None, reveal=self.opts.reveal, path=a.path)
        doc_findings = sa.run_document(secrets.hits)
        a.findings += doc_findings
        from .model import SEV_RANK

        for f in a.findings:
            f.file = a.path
        a.findings.sort(key=lambda f: (-SEV_RANK.get(f.severity, 0), f.line))
        a.tags.sort(key=lambda t: (t.line, t.rule_id))
        a.flows.sort(key=lambda fl: (fl.sink_line, fl.source_line))
        if a.web.get("forms") or a.web.get("hidden_inputs"):
            inputs = a.trust_boundaries.setdefault("untrusted_inputs", [])
            for fm in a.web.get("forms", [])[:40]:
                names = ", ".join(clean(x.get("name") or "?") for x in fm.get("fields", [])[:12])
                inputs.append(f"L{fm['line']}: form {fm['method']} {clean(fm['action'])} fields: {names}")


def mask_report(a: Analysis, raws: List[str]) -> None:
    """Mask secret values wherever the report repeats source text (evidence
    lines, descriptions, tags, strings). The --annotate listing is the
    user's own source and is printed as-is."""
    vals = sorted({v for v in raws if v and len(v) >= 4 and "\n" not in v}, key=len, reverse=True)[:500]
    if not vals:
        return
    from .textsafe import mask

    def m(text: str) -> str:
        if not text:
            return text
        for v in vals:
            if v in text:
                text = text.replace(v, mask(v))
        return text

    for f in a.findings:
        f.evidence = m(f.evidence)
        f.description = m(f.description)
        f.extra = {k: (m(v) if isinstance(v, str) else v) for k, v in f.extra.items()}
    for t in a.tags:
        t.evidence = m(t.evidence)
        t.api = m(t.api)
    for s in a.strings + a.comments:
        s.value = m(s.value)
        s.note = m(s.note)
    for fl in a.flows:
        fl.source = m(fl.source)
        fl.sink = m(fl.sink)
        for st in fl.path:
            st.label = m(st.label)
    for key in ("hidden_inputs", "forms", "meta", "inline_handlers"):
        for it in a.web.get(key, []):
            for k, v in list(it.items()):
                if isinstance(v, str):
                    it[k] = m(v)
            for fld in it.get("fields", []) if isinstance(it, dict) else []:
                for k, v in list(fld.items()):
                    if isinstance(v, str):
                        fld[k] = m(v)


def _merge_tb(a: Dict[str, List[str]], b: Dict[str, List[str]]) -> Dict[str, List[str]]:
    out = {k: list(v) for k, v in a.items()}
    for k, v in b.items():
        lst = out.setdefault(k, [])
        for x in v:
            if x not in lst:
                lst.append(x)
    return out


def _null_extractor(data: bytes) -> Extractor:
    """An extractor with no tree, used to run document-level checks
    (secrets, Trojan Source) on inputs that are not code units."""
    from .langs.base import LangSpec
    from .rules.base import LanguageRules

    ex = Extractor(LangSpec(), LanguageRules(language="none"), FileCtx(data))
    return ex


def analyze_code(data: bytes, path: str = "-", opts: Optional[Options] = None) -> Analysis:
    return Analyzer(opts).analyze(data, path)
