"""Plain-language explanation built from the extracted facts: what each
function does, what kind of program this is, where execution starts, the
order things happen in, and where untrusted data enters and leaves."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from .extract import Extractor
from .model import (CATEGORY_LABELS, CATEGORY_ORDER, SINK_LABELS, SOURCE_LABELS, Analysis, FunctionInfo, Tag,
                    TaintFlow)
from .textsafe import clean, short

VERB: Dict[str, str] = {
    "exec": "runs OS commands", "code-eval": "evaluates dynamic code", "network": "uses network sockets",
    "http-client": "makes HTTP requests", "http-server": "handles HTTP requests", "fs-read": "reads files",
    "fs-write": "writes/deletes files", "fs": "works with the filesystem", "sql": "queries a SQL database",
    "nosql": "queries a NoSQL database", "crypto": "does cryptography/hashing", "deserialize": "deserializes data",
    "env": "reads environment/configuration", "memory": "manipulates raw memory", "process": "manages processes/threads",
    "registry": "uses the Windows registry", "privilege": "changes privileges/identity", "auth": "handles authentication",
    "dom-sink": "writes to the DOM", "dom-source": "reads browser URL/DOM data", "storage": "uses cookies/browser storage",
    "messaging": "uses postMessage", "encoding": "encodes/decodes data", "reflection": "loads code/types dynamically",
    "input": "reads user input", "template": "renders templates", "ldap": "queries LDAP", "xml": "parses XML",
    "recon": "collects host information", "evasion": "checks its environment", "persistence": "installs itself to persist",
    "keylogging": "captures input", "random": "generates random values", "concurrency": "runs work concurrently",
    "ipc": "uses IPC/pipes", "redirect": "redirects/navigates", "logging": "logs output", "regex": "uses regular expressions",
    "exploit": "uses exploit-development helpers", "ssh": "uses SSH", "email": "sends email", "dns": "does DNS lookups",
    "compression": "handles archives/compression",
    "file-include": "includes other PHP files", "upload": "stores uploaded files", "output": "writes response output",
    "validation": "validates/escapes input",
}


def _cat_rank(c: str) -> int:
    return CATEGORY_ORDER.index(c) if c in CATEGORY_ORDER else len(CATEGORY_ORDER)


def build_call_graph(ex: Extractor) -> Dict[str, List[str]]:
    graph: Dict[str, List[str]] = {}
    for f in [ex.module_fn] + ex.functions:
        graph[f.qualname] = []
    for cs in ex.calls:
        caller = cs.fn.qualname
        lst = graph.setdefault(caller, [])
        if cs.local_target is not None and cs.local_target.qualname not in lst and len(lst) < 200:
            lst.append(cs.local_target.qualname)
    # callbacks defined inline are "called" by their enclosing function
    for f in ex.functions:
        if f.parent_qualname and f.name.startswith("<"):
            lst = graph.setdefault(f.parent_qualname, [])
            if f.qualname not in lst and len(lst) < 200:
                lst.append(f.qualname)
    return {k: v for k, v in graph.items() if v or k != "<module>"}


def recursive_functions(graph: Dict[str, List[str]]) -> Set[str]:
    """Members of call-graph cycles (iterative Tarjan SCC)."""
    index: Dict[str, int] = {}
    low: Dict[str, int] = {}
    on: Set[str] = set()
    st: List[str] = []
    out: Set[str] = set()
    counter = 0
    for root in graph:
        if root in index:
            continue
        work: List[Tuple[str, int]] = [(root, 0)]
        while work:
            v, i = work.pop()
            if i == 0:
                index[v] = low[v] = counter
                counter += 1
                st.append(v)
                on.add(v)
            succ = graph.get(v, [])
            if i < len(succ):
                work.append((v, i + 1))
                w = succ[i]
                if w not in index:
                    work.append((w, 0))
                elif w in on:
                    low[v] = min(low[v], index[w])
                continue
            if low[v] == index[v]:
                comp = []
                while True:
                    w = st.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1 or v in graph.get(v, []):
                    out.update(comp)
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
    return out


def function_summaries(ex: Extractor, tags: List[Tag], flows: List[TaintFlow], graph: Dict[str, List[str]]) -> None:
    rec = recursive_functions(graph)
    by_fn: Dict[str, List[Tag]] = {}
    for t in tags:
        by_fn.setdefault(t.function or "<module>", []).append(t)
    flows_by_fn: Dict[str, List[TaintFlow]] = {}
    for fl in flows:
        flows_by_fn.setdefault(fl.function or "<module>", []).append(fl)
    calls_by_fn: Dict[str, List[str]] = {}
    for cs in ex.calls:
        lst = calls_by_fn.setdefault(cs.fn.qualname, [])
        n = short(cs.name, 60)
        if n not in lst and len(lst) < 60:
            lst.append(n)
    for f in [ex.module_fn] + ex.functions:
        f.calls = calls_by_fn.get(f.qualname, [])
        f.local_calls = graph.get(f.qualname, [])
        f.recursive = f.qualname in rec
        ts = by_fn.get(f.qualname, [])
        cats = sorted({t.category for t in ts}, key=_cat_rank)
        f.categories = cats
        parts: List[str] = []
        srcs = sorted({p.source for p in f.params if p.source})
        if f.route:
            parts.append(f"handles {f.route}")
        if srcs:
            parts.append("receives " + ", ".join(SOURCE_LABELS.get(s, s) for s in srcs))
        for c in cats[:6]:
            apis = [t.api for t in ts if t.category == c]
            uniq = list(dict.fromkeys(apis))[:3]
            parts.append(f"{VERB.get(c, c)} ({', '.join(uniq)})")
        locals_ = [q.split(".")[-1] for q in f.local_calls if not q.split(".")[-1].startswith("<")][:5]
        if locals_:
            parts.append("calls " + ", ".join(f"{n}()" for n in locals_))
        fls = flows_by_fn.get(f.qualname, [])
        if fls:
            sinks = list(dict.fromkeys(SINK_LABELS.get(fl.sink_kind, fl.sink_kind) for fl in fls))[:3]
            parts.append("passes untrusted data into " + ", ".join(sinks))
        ctl = []
        if f.loops:
            ctl.append(f"{f.loops} loop{'s' if f.loops > 1 else ''}")
        if f.branches:
            ctl.append(f"{f.branches} branch{'es' if f.branches > 1 else ''}")
        if f.try_blocks:
            ctl.append("error handling")
        if f.recursive:
            ctl.append("recursive")
        if f.is_async:
            ctl.append("async")
        summary = "; ".join(parts) if parts else ("no notable API use" if f.qualname != "<module>" else "")
        if ctl and f.qualname != "<module>":
            summary += (" — " if summary else "") + ", ".join(ctl)
        f.summary = summary[:400]


def detect_entries(ex: Extractor) -> List[str]:
    out: List[str] = list(ex.entries)
    for f in ex.functions:
        if not f.is_entry:
            reason = ex.spec.entry_reason(f, ex)
            if reason:
                f.is_entry = True
                f.entry_reason = reason
        if f.is_entry:
            label = f"{f.qualname}() — {f.entry_reason}" if f.entry_reason else f"{f.qualname}()"
            if f.route:
                label += f" [{f.route}]"
            out.append(f"{label} (line {f.line})")
    for f in ex.functions:
        if f.node is not None and f.node.id in ex.exported and not f.is_entry:
            out.append(f"{f.qualname}() — exported (line {f.line})")
    top = [cs for cs in ex.calls if cs.fn is ex.module_fn]
    if top and ex.spec.name in ("python", "javascript", "typescript", "tsx"):
        out.append(f"top-level code runs on load/import ({len(top)} call{'s' if len(top) != 1 else ''})")
    return list(dict.fromkeys(out))[:60]


def execution_outline(ex: Extractor, graph: Dict[str, List[str]], max_lines: int = 40) -> List[str]:
    out: List[str] = []
    fn_by_q = {f.qualname: f for f in ex.functions}
    called: Set[str] = {c for v in graph.values() for c in v}
    roots: List[str] = []
    if any(cs.fn is ex.module_fn for cs in ex.calls):
        roots.append("<module>")
    roots += [f.qualname for f in ex.functions if f.is_entry]
    if not roots:
        roots = [f.qualname for f in ex.functions if f.qualname not in called and not f.name.startswith("<")][:8]

    def label(q: str) -> str:
        f = fn_by_q.get(q) or (ex.module_fn if q == "<module>" else None)
        if f is None:
            return q
        cats = ", ".join(f.categories[:4])
        name = "top-level code" if q == "<module>" else f"{q}()"
        return f"{name}" + (f"  [{cats}]" if cats else "")

    seen: Set[str] = set()
    for r in roots:
        if len(out) >= max_lines:
            break
        stack: List[Tuple[str, int]] = [(r, 0)]
        while stack and len(out) < max_lines:
            q, d = stack.pop()
            pre = "  " * d + ("└─ " if d else "")
            if q in seen and d > 0:
                out.append(pre + label(q).split("  [")[0] + "  (see above)")
                continue
            seen.add(q)
            out.append(pre + label(q))
            if d >= 5:
                continue
            for c in reversed(graph.get(q, [])[:12]):
                stack.append((c, d + 1))
    return out


def program_kind(ex: Extractor, routes: list, tags: List[Tag], web: Dict[str, Any], lang: str) -> List[str]:
    cats = {t.category for t in tags}
    mods = {i.module.split(".")[0].split("/")[0].split("::")[0].lower() for i in ex.imports}
    mods |= {i.module.lower() for i in ex.imports}
    kinds: List[str] = []
    fw = None
    for name, keys in (("Flask", ("flask",)), ("FastAPI", ("fastapi",)), ("Django", ("django",)), ("Express", ("express",)),
                       ("Koa", ("koa",)), ("Fastify", ("fastify",)), ("Next.js", ("next",)), ("NestJS", ("@nestjs",)),
                       ("ASP.NET", ("microsoft.aspnetcore",)), ("Gin", ("github.com/gin-gonic/gin",)),
                       ("Echo", ("github.com/labstack/echo",)), ("Fiber", ("github.com/gofiber/fiber",)),
                       ("actix-web", ("actix_web",)), ("axum", ("axum",)), ("Rocket", ("rocket",)), ("Tornado", ("tornado",)),
                       ("aiohttp", ("aiohttp",))):
        if any(m == k or m.startswith(k) for m in mods for k in keys):
            fw = name
            break
    if lang == "bash":
        kinds.append("shell script (what it can do depends on who runs it: a root cron job, a sudo rule, a SUID wrapper)")
        return kinds
    if lang == "php":
        srcs = {t.source for t in tags if t.source}
        if "http" in srcs or "http-server" in cats or "file-include" in cats or "output" in cats:
            fw2 = next((n for n, k in (("Laravel", "illuminate"), ("Symfony", "symfony")) if any(m.startswith(k) for m in mods)), "")
            kinds.append("PHP web page / endpoint (top-level code runs on every request)" + (f" ({fw2})" if fw2 else ""))
        elif "argv" in srcs:
            kinds.append("command-line tool")
        else:
            kinds.append("PHP include / library file")
        return kinds
    if routes or "http-server" in cats:
        kinds.append(f"web server / API{' (' + fw + ')' if fw else ''} with {len(routes)} route{'s' if len(routes) != 1 else ''}")
    if lang in ("javascript", "typescript", "tsx") and ({"dom-sink", "dom-source", "storage", "messaging"} & cats or
                                                        web.get("event_handlers")):
        kinds.append("browser-side script (runs in the visitor's browser)")
    param_srcs = {p.source for f in ex.functions for p in f.params if p.source}
    if {"argv"} & ({t.source for t in tags if t.source} | param_srcs) or any(m in mods for m in ("argparse", "click", "typer", "clap", "flag",
                                                                                  "commander", "yargs", "optparse")):
        kinds.append("command-line tool")
    if "exploit" in cats or any(m in mods for m in ("pwn", "pwntools")):
        kinds.append("exploit/CTF helper script")
    if "network" in cats and not routes and "http-server" not in cats:
        kinds.append("raw network client/server")
    if "http-client" in cats and not kinds:
        kinds.append("HTTP client / scraper")
    if not kinds:
        has_entry = any(f.is_entry for f in ex.functions) or ex.entries
        kinds.append("program" if has_entry else "library/module code (no obvious entry point)")
    return kinds


def trust_boundaries(ex: Extractor, tags: List[Tag], flows: List[TaintFlow], web: Dict[str, Any]) -> Dict[str, List[str]]:
    inputs: List[str] = []
    for t in tags:
        if t.source:
            inputs.append(f"L{t.line}: {SOURCE_LABELS.get(t.source, t.source)} via {t.api}")
    for f in ex.functions:
        for p in f.params:
            if p.source:
                inputs.append(f"L{f.line}: {SOURCE_LABELS.get(p.source, p.source)} via parameter '{p.name}' of {f.qualname}()")
    sinks: List[str] = []
    for t in tags:
        if t.sink:
            sinks.append(f"L{t.line}: {SINK_LABELS.get(t.sink, t.sink)} via {t.api}")
    external: List[str] = []
    for t in tags:
        if t.category in ("http-client", "network", "ssh", "dns", "email"):
            external.append(f"L{t.line}: {t.description} ({t.api})")
    for r in web.get("requests", [])[:50]:
        if r.get("target"):
            external.append(f"L{r['line']}: request to {clean(r['target'])}")
    crossing = [f"L{fl.source_line}→L{fl.sink_line}: {SOURCE_LABELS.get(fl.source_kind, fl.source_kind)} → "
                f"{SINK_LABELS.get(fl.sink_kind, fl.sink_kind)}" for fl in flows]
    out = {"untrusted_inputs": inputs, "sensitive_operations": sinks, "external_communication": external,
           "input_to_sink_flows": crossing}
    return {k: list(dict.fromkeys(v))[:80] for k, v in out.items() if v}


def summary_lines(a: Analysis) -> List[str]:
    lines: List[str] = []
    fns = [f for f in a.functions if not f.name.startswith("<")]
    cbs = len(a.functions) - len(fns)
    struct = f"{len(fns)} function{'s' if len(fns) != 1 else ''}"
    if cbs:
        struct += f" (+{cbs} anonymous/callback)"
    if a.classes:
        struct += f", {len(a.classes)} class{'es' if len(a.classes) != 1 else ''}/type{'s' if len(a.classes) != 1 else ''}"
    if a.imports:
        struct += f", {len(a.imports)} import{'s' if len(a.imports) != 1 else ''}"
    lines.append(f"{a.language_display}, {a.lines} lines: {struct}.")
    cats: Dict[str, int] = {}
    for t in a.tags:
        cats[t.category] = cats.get(t.category, 0) + 1
    if cats:
        top = sorted(cats, key=_cat_rank)[:8]
        lines.append("What it does: " + "; ".join(VERB.get(c, c) for c in top) + ".")
    if a.routes:
        rs = ", ".join(f"{r.method} {clean(r.path)}" for r in a.routes[:6])
        lines.append(f"Routes: {rs}{' …' if len(a.routes) > 6 else ''}.")
    if a.flows:
        kinds = list(dict.fromkeys(f"{SOURCE_LABELS.get(f.source_kind, f.source_kind)} → "
                                   f"{SINK_LABELS.get(f.sink_kind, f.sink_kind)}" for f in a.flows))
        lines.append(f"Untrusted data flows: {len(a.flows)} ({'; '.join(kinds[:4])}).")
    sev: Dict[str, int] = {}
    for f in a.findings:
        sev[f.severity] = sev.get(f.severity, 0) + 1
    if sev:
        order = ["critical", "high", "medium", "low", "info"]
        lines.append("Security flags: " + ", ".join(f"{sev[s]} {s}" for s in order if s in sev) + " (see Security section).")
    interesting = [s for s in a.strings if s.kind in ("flag", "jwt", "encoded", "url", "endpoint")]
    if interesting:
        kinds2: Dict[str, int] = {}
        for s in interesting:
            kinds2[s.kind] = kinds2.get(s.kind, 0) + 1
        lines.append("Interesting strings: " + ", ".join(f"{v} {k}{'s' if v != 1 else ''}" for k, v in kinds2.items()) + ".")
    if a.quality.status != "clean":
        lines.append(f"Parse quality: {a.quality.status} — results for broken regions are best-effort.")
    return lines
