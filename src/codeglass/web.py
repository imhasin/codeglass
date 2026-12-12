"""Web-specific understanding.

* Code level (any language, from the extractor): routes and their handlers,
  request inputs used, outbound requests (fetch / XHR / HTTP clients), DOM
  event handlers, DOM write sinks, browser storage keys, postMessage
  listeners and whether they check ``event.origin``.
* Document level: HTML (forms, hidden inputs, scripts, inline handlers,
  ``javascript:`` URLs, links, iframes, meta tags, comments, server-side
  template markers) and CSS (imports, ``url()`` references, hidden elements,
  attribute-selector + ``url()`` exfiltration patterns).
"""

from __future__ import annotations

import html as _html
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .extract import Extractor
from .langs.base import FileCtx, walk
from .model import Route
from .textsafe import clean, short

ROUTE_DECORATOR_TAILS = ("route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "head", "options",
                         "Get", "Post", "Put", "Delete", "Patch", "All", "Head", "Options", "HttpGet", "HttpPost", "HttpPut",
                         "HttpDelete", "HttpPatch", "HttpHead", "HttpOptions", "Route", "AcceptVerbs")
CLASS_PREFIX_DECOS = ("Controller", "Route", "RoutePrefix", "Blueprint")
ANY_METHOD_TAILS = ("HandleFunc", "Handle", "route", "Route", "path", "re_path", "url", "add_url_rule", "add_route", "Any",
                    "Map", "MapMethods", "All", "all", "any", "match", "Match", "Methods")
HTTP_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "del"}
MAX_HTML_NODES = 400_000
MAX_ROUTES = 2000
MAX_LISTENERS = 200


def _verb_of(tail: str) -> str:
    t = tail
    for pre in ("Http", "Map", "add_"):
        if t.startswith(pre) and len(t) > len(pre):
            t = t[len(pre):]
    low = t.lower()
    if low in HTTP_VERBS:
        return "DELETE" if low == "del" else low.upper()
    if low in ("use",):
        return "USE"
    if low == "websocket":
        return "WS"
    return "ANY"


def _route_params(path: str) -> List[str]:
    out: List[str] = []
    i, n = 0, len(path)
    while i < n and len(out) < 20:
        c = path[i]
        if c in "<{":
            close = ">" if c == "<" else "}"
            j = path.find(close, i + 1, min(n, i + 100))
            if j == -1:
                break
            name = path[i + 1:j].split(":")[-1].strip().lstrip("*")
            if name and name.replace("_", "").isalnum():
                out.append(name)
            i = j + 1
        elif c == ":" and i + 1 < n and (path[i + 1].isalpha() or path[i + 1] == "_") and (i == 0 or path[i - 1] == "/"):
            j = i + 1
            while j < n and (path[j].isalnum() or path[j] == "_"):
                j += 1
            out.append(path[i + 1:j])
            i = j
        else:
            i += 1
    return out


def _decorator_literal(ex: Extractor, nodes: List[Any]) -> Optional[str]:
    for n in nodes[:3]:
        lit = ex._literal(n)
        if lit is not None:
            return lit
        # C# attribute_argument / Python keyword wrappers
        for c in n.children:
            if c.is_named:
                lit = ex._literal(c)
                if lit is not None:
                    return lit
    return None


def _methods_kw(ex: Extractor, nodes: List[Any]) -> List[str]:
    out: List[str] = []
    for n in nodes[1:]:
        txt = ex.ctx.text(n, 300).upper().replace('"', "'")
        for verb in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
            if f"'{verb}'" in txt and verb not in out:
                out.append(verb)
    return out


def _class_prefix(ex: Extractor, class_name: Optional[str]) -> str:
    if not class_name:
        return ""
    for c in ex.classes:
        if c.name != class_name:
            continue
        for dname, dnodes in getattr(c, "_decorator_args", []) or []:
            tail = dname.split(".")[-1].split("(")[0]
            if tail in CLASS_PREFIX_DECOS:
                lit = _decorator_literal(ex, dnodes)
                if lit:
                    ctrl = class_name[:-len("Controller")] if class_name.endswith("Controller") else class_name
                    return lit.replace("[controller]", ctrl.lower()).replace("[Controller]", ctrl)
    return ""


def _join(prefix: str, path: str) -> str:
    if not prefix:
        return path
    return "/" + "/".join(s for s in (prefix.strip("/"), path.strip("/")) if s)


def find_routes(ex: Extractor) -> List[Route]:
    routes: List[Route] = []
    lang = ex.spec.name
    rm = set(ex.rules.route_methods)
    fw = {
        "python": "python web framework", "javascript": "node web framework", "typescript": "node web framework",
        "tsx": "node web framework", "go": "go net/http-style router", "csharp": "ASP.NET", "rust": "rust web framework",
    }.get(lang, "")
    # 1) registrations: app.get('/x', handler), http.HandleFunc("/x", h), path('x/', view), .route("/x", get(h))
    for cs in ex.calls:
        if len(routes) >= MAX_ROUTES:
            break
        if not cs.raw or not cs.args:
            continue
        tail = cs.raw.split(".")[-1]
        if tail not in rm:
            continue
        path = ex._literal(cs.args[0])
        if path is None:
            continue
        if not (path.startswith("/") or path == "*" or (lang == "python" and tail in ("path", "re_path", "url")) or
                path.startswith("^")):
            continue
        handlers: List[str] = []
        method = _verb_of(tail)
        for a in cs.args[1:6]:
            f = ex.fn_by_node.get(a.id)
            if f is None:
                # arrow function wrapped in parens / call wrapper get(handler)
                inner = ex.calls_by_id.get(a.id)
                if inner is not None and inner.raw:
                    itail = inner.raw.split(".")[-1]
                    if itail.lower() in HTTP_VERBS or itail.lower() in ("any", "on"):
                        method = _verb_of(itail)
                        for ia in inner.args[:2]:
                            handlers.append(ex.spec.dotted(ia, ex.ctx) or ex.ctx.text(ia, 60))
                        continue
                d = ex.spec.dotted(a, ex.ctx)
                if d:
                    handlers.append(d)
                continue
            handlers.append(f.qualname)
        if not handlers and len(cs.args) < 2:
            continue  # cache.get('/key') and friends
        for h in handlers or ["<inline>"]:
            routes.append(Route(method=method, path=path, handler=h, line=cs.line, framework=fw, params=_route_params(path)))
            _mark_handler(ex, h, f"{method} {path}")
    # 2) decorators / attributes on functions
    for f in ex.functions:
        for dname, dnodes in getattr(f, "_decorator_args", []) or []:
            tail = dname.split(".")[-1].split("(")[0]
            if tail not in ROUTE_DECORATOR_TAILS:
                continue
            if lang == "python" and "." not in dname:
                continue
            path = _decorator_literal(ex, dnodes) or ""
            if lang in ("python", "rust") and not path.startswith("/"):
                continue
            prefix = _class_prefix(ex, f.parent_class) if lang in ("csharp", "javascript", "typescript", "tsx") else ""
            full = _join(prefix, path) if (prefix or path) else "/"
            methods = _methods_kw(ex, dnodes) if tail == "route" else []
            verb = "/".join(methods) if methods else _verb_of(tail)
            routes.append(Route(method=verb, path=full, handler=f.qualname, line=f.line, framework=fw,
                                params=_route_params(full)))
            f.route = f"{verb} {full}"
            f.is_entry = True
            f.entry_reason = f.entry_reason or "HTTP route handler"
            break
    # 3) C# controller actions without attributes
    if lang == "csharp":
        have = {r.handler for r in routes}
        for f in ex.functions:
            if f.parent_class and f.parent_class.endswith("Controller") and f.kind == "method" and f.qualname not in have \
                    and not f.name.startswith("<") and f.body is not None and \
                    not any(d.split(".")[-1] in ("DllImport", "LibraryImport", "NonAction") for d in f.decorators):
                prefix = _class_prefix(ex, f.parent_class) or f"/{f.parent_class[:-len('Controller')].lower()}"
                path = _join(prefix, f.name)
                routes.append(Route(method="ANY", path=path, handler=f.qualname, line=f.line, framework="ASP.NET (convention)"))
                f.route = f.route or f"ANY {path} (by convention)"
                f.is_entry = True
                f.entry_reason = f.entry_reason or "controller action"
    return routes


def _mark_handler(ex: Extractor, name: str, route: str) -> None:
    f = ex.fn_by_qual.get(name)
    if f is None:
        last = name.split(".")[-1]
        cands = [g for g in ex.functions if g.name == last]
        f = cands[0] if len(cands) == 1 else None
    if f is not None:
        f.route = f.route or route
        f.is_entry = True
        f.entry_reason = f.entry_reason or "HTTP route handler"


# ---------------------------------------------------------------------- code-level web facts
def _key_of(ex: Extractor, node) -> Optional[str]:
    """``req.query.get('cmd')`` / ``request.form['x']`` -> 'cmd' / 'x'."""
    p = ex.parent(node)
    hops = 0
    while p is not None and hops < 3:
        cs = ex.calls_by_id.get(p.id)
        if cs is not None and cs.callee is not None and cs.args:
            cp = ex.parent(cs.callee)
            if cs.callee.id == node.id or (cp is not None and cp.id == node.id) or \
                    ex.spec.receiver(cs.callee) is not None and ex.spec.receiver(cs.callee).id == node.id:
                return _string_key(ex, cs.args[0])
        if p.type in ex.spec.subscript_types:
            for c in reversed(p.children):
                if c.is_named and c.id != node.id:
                    return _string_key(ex, c)
        p = ex.parent(p)
        hops += 1
    return None


def _string_key(ex: Extractor, node) -> Optional[str]:
    lit = ex._literal(node)
    if lit is None or lit.lstrip("-").isdigit() or lit in ("true", "false") or len(lit) > 80:
        return None
    return lit


KEYED_SOURCE_TAILS = {"get", "getall", "getlist", "getparameter", "getheader", "param", "params", "query", "form", "formvalue",
                      "postform", "postformvalue", "defaultquery", "getquery", "header", "headers", "cookie", "cookies",
                      "getvalue", "getstring", "getitem", "getqueryparameter", "value", "values", "arg", "args", "body"}


def code_web_facts(ex: Extractor) -> Dict[str, Any]:
    out: Dict[str, Any] = {"inputs": [], "requests": [], "event_handlers": [], "dom_sinks": [], "storage": [],
                           "message_listeners": []}
    seen = set()
    # inputs
    for m in ex.members:
        for h in m.hits:
            if h.source and not m.write:
                key = _key_of(ex, m.node)
                item = {"source": h.source, "expr": short(m.dotted, 80), "key": key, "line": m.line, "function": m.fn.qualname}
                k = (item["expr"], key, m.line)
                if k not in seen:
                    seen.add(k)
                    out["inputs"].append(item)
                break
    for cs in ex.calls:
        for h in cs.hits:
            if h.source:
                tail = cs.raw.split(".")[-1].lower() if cs.raw else ""
                key = _string_key(ex, cs.args[0]) if cs.args and tail in KEYED_SOURCE_TAILS else None
                item = {"source": h.source, "expr": short(cs.name, 80) + "()", "key": key, "line": cs.line,
                        "function": cs.fn.qualname}
                k = (item["expr"], key, cs.line)
                if k not in seen:
                    seen.add(k)
                    out["inputs"].append(item)
                break
    for f in ex.functions:
        for p in f.params:
            if p.source:
                out["inputs"].append({"source": p.source, "expr": f"parameter {p.name}", "key": None, "line": f.line,
                                      "function": f.qualname})
    # outbound requests
    for cs in ex.calls:
        if any(h.category in ("http-client",) or h.sink == "ssrf" for h in cs.hits):
            url = ex._literal(cs.args[0]) if cs.args else None
            if url is None and cs.args:
                url = short(" ".join(ex.ctx.text(cs.args[0], 200).split()), 120)
            tail = cs.raw.split(".")[-1].lower() if cs.raw else ""
            method = tail.upper() if tail in HTTP_VERBS else ""
            if not method:
                for a in cs.args[1:3]:
                    txt = ex.ctx.text(a, 400)
                    low = txt.lower()
                    i = low.find("method")
                    if i != -1:
                        for verb in ("post", "put", "delete", "patch", "get"):
                            if verb in low[i:i + 30]:
                                method = verb.upper()
                                break
            out["requests"].append({"api": short(cs.name, 60), "target": url, "method": method or None, "line": cs.line,
                                    "function": cs.fn.qualname, "dynamic": ex._literal(cs.args[0]) is None if cs.args else True})
    # DOM event handlers
    for cs in ex.calls:
        if not cs.raw:
            continue
        tail = cs.raw.split(".")[-1]
        if tail in ("addEventListener", "on", "once") and cs.args:
            ev = ex._literal(cs.args[0])
            if ev is None:
                continue
            target = ".".join(cs.raw.split(".")[:-1]) or "this"
            handler = None
            if len(cs.args) > 1:
                hf = ex.fn_by_node.get(cs.args[1].id)
                handler = hf.qualname if hf is not None else (ex.spec.dotted(cs.args[1], ex.ctx) or None)
            out["event_handlers"].append({"target": short(target, 60), "event": ev, "handler": handler, "line": cs.line})
    for m in ex.members:
        last = m.dotted.split(".")[-1]
        if m.write and last.startswith("on") and len(last) > 3 and last[2:].isalpha() and last.islower():
            out["event_handlers"].append({"target": short(".".join(m.dotted.split(".")[:-1]) or "window", 60), "event": last[2:],
                                          "handler": None, "line": m.line})
    for key, _v, line, _fn in ex.kvs:
        if key.startswith("on") and len(key) > 3 and key[2].isupper() and key[2:].isalpha():
            out["event_handlers"].append({"target": "JSX element", "event": key[2:].lower(), "handler": None, "line": line})
    # DOM sinks
    for m in ex.members:
        for h in m.hits:
            if m.write and h.sink in ("xss", "redirect", "code"):
                out["dom_sinks"].append({"sink": short(m.dotted, 80), "kind": h.sink, "line": m.line})
                break
    for cs in ex.calls:
        for h in cs.hits:
            if h.category == "dom-sink" or (h.sink in ("xss", "code") and ex.spec.name in ("javascript", "typescript", "tsx")):
                out["dom_sinks"].append({"sink": short(cs.name, 80) + "()", "kind": h.sink or h.category, "line": cs.line})
                break
    # storage keys
    for cs in ex.calls:
        for h in cs.hits:
            if h.category == "storage" and cs.args:
                out["storage"].append({"api": short(cs.name, 60), "key": ex._literal(cs.args[0]), "line": cs.line})
                break
    # postMessage listeners
    for f in ex.functions:
        if len(out["message_listeners"]) >= MAX_LISTENERS:
            break
        if f.params and f.params[0].source == "message" and f.node is not None:
            body = ex.ctx.text(f.node, 50_000)
            checks = ".origin" in body or "origin" in body.replace(f.params[0].name + ".data", "")
            out["message_listeners"].append({"function": f.qualname, "line": f.line, "checks_origin": bool(checks),
                                             "param": f.params[0].name})
    return {k: v[:500] for k, v in out.items() if v}


# ---------------------------------------------------------------------- HTML documents
@dataclass
class EmbeddedCode:
    kind: str  # script | handler | javascript-url | style
    lang: str  # javascript / typescript / css / json / other
    code: bytes
    line: int  # absolute line of the first code byte
    label: str
    col: int = 0


@dataclass
class HtmlFacts:
    forms: List[Dict[str, Any]] = field(default_factory=list)
    hidden_inputs: List[Dict[str, Any]] = field(default_factory=list)
    scripts: List[Dict[str, Any]] = field(default_factory=list)
    inline_handlers: List[Dict[str, Any]] = field(default_factory=list)
    links: List[Dict[str, Any]] = field(default_factory=list)
    iframes: List[Dict[str, Any]] = field(default_factory=list)
    meta: List[Dict[str, Any]] = field(default_factory=list)
    comments: List[Tuple[str, int]] = field(default_factory=list)
    templates: List[str] = field(default_factory=list)
    hidden_elements: List[Dict[str, Any]] = field(default_factory=list)
    code: List[EmbeddedCode] = field(default_factory=list)
    attr_values: List[Tuple[str, int]] = field(default_factory=list)
    text_values: List[Tuple[str, int]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = {
            "forms": self.forms, "hidden_inputs": self.hidden_inputs, "scripts": self.scripts,
            "inline_handlers": self.inline_handlers, "links": self.links, "iframes": self.iframes, "meta": self.meta,
            "server_templates": self.templates, "hidden_elements": self.hidden_elements,
        }
        return {k: v for k, v in d.items() if v}


SCRIPT_JS_TYPES = ("", "text/javascript", "application/javascript", "module", "text/babel", "text/jsx", "application/ecmascript",
                   "text/ecmascript")
URL_ATTRS = {"a": "href", "link": "href", "area": "href", "iframe": "src", "frame": "src", "embed": "src", "object": "data",
             "img": "src", "source": "src", "video": "src", "audio": "src", "form": "action", "base": "href", "script": "src"}


def _attrs(ctx: FileCtx, start_tag) -> Dict[str, Tuple[str, int, Any]]:
    """name -> (value, line, value node)."""
    out: Dict[str, Tuple[str, int, Any]] = {}
    for a in start_tag.children:
        if a.type != "attribute":
            continue
        name_n = None
        val_n = None
        for c in a.children:
            if c.type == "attribute_name":
                name_n = c
            elif c.type == "attribute_value":
                val_n = c
            elif c.type == "quoted_attribute_value":
                for cc in c.children:
                    if cc.type == "attribute_value":
                        val_n = cc
        if name_n is None:
            continue
        name = ctx.text(name_n, 100).lower()
        raw = ctx.text(val_n, 20000) if val_n is not None else ""
        val = _html.unescape(raw) if "&" in raw else raw
        if name not in out:
            out[name] = (val, ctx.line(val_n if val_n is not None else name_n), val_n)
    return out


def _tag(ctx: FileCtx, start_tag) -> str:
    for c in start_tag.children:
        if c.type == "tag_name":
            return ctx.text(c, 50).lower()
    return ""


def _is_hidden_style(style: str) -> bool:
    s = style.replace(" ", "").lower()
    return any(k in s for k in ("display:none", "visibility:hidden", "opacity:0;", "font-size:0", "left:-9999", "height:0;",
                                "width:0;")) or s.endswith("opacity:0")


def analyse_html(root, ctx: FileCtx) -> HtmlFacts:
    facts = HtmlFacts()
    src = ctx.src
    low = src[:2_000_000].lower()
    for marker, name in ((b"<?php", "PHP"), (b"<?=", "PHP short echo"), (b"<%", "ASP/JSP/EJS"), (b"{{", "mustache-style ({{ }})"),
                         (b"{%", "Jinja/Twig/Liquid blocks"), (b"@model", "Razor"), (b"th:", "Thymeleaf"),
                         (b"v-html", "Vue v-html (raw HTML binding)")):
        if marker in low:
            facts.templates.append(name)
    count = 0
    form_stack: List[Tuple[int, Dict[str, Any]]] = []  # (end_byte, form)
    stack: List[Tuple[Any, Any]] = [(root, None)]
    while stack and count < MAX_HTML_NODES:
        node, parent = stack.pop()
        for c in reversed(node.children):
            stack.append((c, node))
        count += 1
        t = node.type
        while form_stack and node.start_byte >= form_stack[-1][0]:
            form_stack.pop()
        if t == "comment":
            facts.comments.append((ctx.text(node, 4000), ctx.line(node)))
            continue
        if t == "text" and len(facts.text_values) < 2000:
            txt = ctx.text(node, 2000).strip()
            if txt:
                facts.text_values.append((txt, ctx.line(node)))
            continue
        if t not in ("start_tag", "self_closing_tag"):
            continue
        tag = _tag(ctx, node)
        attrs = _attrs(ctx, node)
        line = ctx.line(node)
        el = parent
        for name, (val, vline, vnode) in attrs.items():
            if val and len(facts.attr_values) < 5000:
                facts.attr_values.append((val, vline))
            if name.startswith("on") and len(name) > 2 and val.strip():
                facts.inline_handlers.append({"tag": tag, "event": name[2:], "code": short(val, 160), "line": vline})
                if vnode is not None:
                    facts.code.append(EmbeddedCode("handler", "javascript", src[vnode.start_byte:vnode.end_byte], vline,
                                                   f"inline {name} on <{tag}>", col=vnode.start_point[1]))
            if name in ("href", "src", "action", "formaction", "data", "xlink:href") and \
                    val.strip().lower().replace("\t", "").replace("\n", "").startswith("javascript:"):
                if vnode is not None:
                    off = src[vnode.start_byte:vnode.end_byte].lower().find(b"javascript:") + len(b"javascript:")
                    facts.code.append(EmbeddedCode("javascript-url", "javascript", src[vnode.start_byte + off:vnode.end_byte],
                                                   vline, f"javascript: URL in <{tag} {name}>", col=vnode.start_point[1] + off))
        style = attrs.get("style", ("", 0, None))[0]
        if "hidden" in attrs or (style and _is_hidden_style(style)) or attrs.get("type", ("",))[0].lower() == "hidden":
            if tag != "input":
                text = ""
                if el is not None:
                    text = " ".join(clean(ctx.text(el, 600)).split())
                facts.hidden_elements.append({"tag": tag, "line": line, "content": short(text, 200)})
        if tag == "form":
            form = {"action": attrs.get("action", ("",))[0] or "(same page)", "method": (attrs.get("method", ("GET",))[0] or "GET").upper(),
                    "id": attrs.get("id", ("",))[0] or attrs.get("name", ("",))[0], "line": line, "fields": [],
                    "enctype": attrs.get("enctype", ("",))[0]}
            facts.forms.append(form)
            if el is not None:
                form_stack.append((el.end_byte, form))
        elif tag in ("input", "select", "textarea", "button"):
            itype = (attrs.get("type", ("text" if tag == "input" else tag,))[0] or "text").lower()
            fld = {"tag": tag, "type": itype, "name": attrs.get("name", ("",))[0] or attrs.get("id", ("",))[0],
                   "value": attrs.get("value", ("",))[0], "line": line}
            if form_stack:
                form_stack[-1][1]["fields"].append(fld)
            if itype == "hidden":
                facts.hidden_inputs.append(fld)
        elif tag == "script":
            stype = attrs.get("type", ("",))[0].strip().lower()
            if "src" in attrs:
                facts.scripts.append({"src": attrs["src"][0], "line": line, "type": stype or "javascript",
                                      "integrity": "integrity" in attrs})
            raw = None
            if el is not None:
                for c in el.children:
                    if c.type == "raw_text":
                        raw = c
            if raw is not None and raw.end_byte > raw.start_byte:
                lang = "javascript" if stype in SCRIPT_JS_TYPES else ("typescript" if "typescript" in stype else
                                                                      "json" if "json" in stype else "other")
                facts.scripts.append({"src": None, "line": ctx.line(raw), "type": stype or "javascript",
                                      "bytes": raw.end_byte - raw.start_byte})
                tlabel = f" type={stype}" if stype and lang != "javascript" else ""
                facts.code.append(EmbeddedCode("script", lang, src[raw.start_byte:raw.end_byte], ctx.line(raw),
                                               f"<script{tlabel}> at line {ctx.line(raw)}", col=raw.start_point[1]))
        elif tag == "style" and el is not None:
            for c in el.children:
                if c.type == "raw_text" and c.end_byte > c.start_byte:
                    facts.code.append(EmbeddedCode("style", "css", src[c.start_byte:c.end_byte], ctx.line(c),
                                                   f"<style> at line {ctx.line(c)}", col=c.start_point[1]))
        elif tag == "meta":
            name = attrs.get("name", ("",))[0] or attrs.get("property", ("",))[0] or attrs.get("http-equiv", ("",))[0]
            content = attrs.get("content", ("",))[0]
            if name or content:
                facts.meta.append({"name": name, "content": short(content, 160), "line": line})
        if tag == "iframe":
            facts.iframes.append({"src": attrs.get("src", ("",))[0] or attrs.get("srcdoc", ("",))[0][:120],
                                  "sandbox": attrs.get("sandbox", (None,))[0], "line": line})
        ua = URL_ATTRS.get(tag)
        if ua and ua in attrs and tag not in ("form", "script", "iframe"):
            facts.links.append({"tag": tag, "url": attrs[ua][0], "line": line})
    return facts


# ---------------------------------------------------------------------- CSS
def analyse_css(root, ctx: FileCtx) -> Dict[str, Any]:
    out: Dict[str, Any] = {"imports": [], "urls": [], "hidden_rules": [], "exfil_patterns": [], "content_strings": []}
    for node in walk(root, MAX_HTML_NODES):
        t = node.type
        if t == "import_statement":
            out["imports"].append({"target": short(ctx.text(node, 300).replace("@import", "").strip(" ;"), 160),
                                   "line": ctx.line(node)})
        elif t == "call_expression":
            fname = None
            for c in node.children:
                if c.type == "function_name":
                    fname = ctx.text(c, 20).lower()
            if fname == "url":
                arg = ctx.text(node, 600)[4:-1].strip().strip("'\"")
                out["urls"].append({"url": short(arg, 200), "line": ctx.line(node)})
        elif t == "rule_set":
            sel = None
            block = None
            for c in node.children:
                if c.type == "selectors":
                    sel = c
                elif c.type == "block":
                    block = c
            if sel is None or block is None:
                continue
            sel_text = " ".join(ctx.text(sel, 400).split())
            body = ctx.text(block, 4000)
            compact = body.replace(" ", "").lower()
            if _is_hidden_style(compact.strip("{}")):
                out["hidden_rules"].append({"selector": short(sel_text, 120), "line": ctx.line(node)})
            has_attr_sel = any(op in sel_text for op in ("^=", "$=", "*=", "~=", "|=", "=")) and "[" in sel_text
            if has_attr_sel and "url(" in compact:
                out["exfil_patterns"].append({"selector": short(sel_text, 160), "line": ctx.line(node)})
            if "content:" in compact:
                i = body.find("content")
                out["content_strings"].append({"selector": short(sel_text, 80), "value": short(body[i:i + 160], 120),
                                               "line": ctx.line(node)})
    return {k: v[:300] for k, v in out.items() if v}
