"""Language specification base class.

A LangSpec tells the generic extractor which tree-sitter node types mean
"function", "call", "assignment" and so on, and supplies small hooks for the
places where grammars differ. Adding a language = one LangSpec subclass plus
a rule pack in ``codeglass.rules``.

Everything here walks trees iteratively: a hostile snippet with 100k nested
brackets must not blow the Python stack.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..model import ParamInfo
from ..textsafe import clean

Node = Any  # tree_sitter.Node

MAX_TEXT = 4000
MAX_DOTTED_SEGS = 48


class FileCtx:
    """Source bytes plus line bookkeeping for one analysed unit. ``line_offset``
    shifts reported lines when the unit is embedded (a <script> in HTML)."""

    def __init__(self, src: bytes, line_offset: int = 0, col_offset: int = 0, parent_lines: Optional[List[bytes]] = None):
        self.src = src
        self.line_offset = line_offset
        self.col_offset = col_offset
        self._lines: Optional[List[bytes]] = parent_lines
        self._abs = parent_lines is not None  # parent_lines are indexed by absolute line number

    @property
    def lines(self) -> List[bytes]:
        if self._lines is None:
            self._lines = self.src.split(b"\n")
        return self._lines

    def text(self, node: Node, limit: int = MAX_TEXT) -> str:
        if node is None:
            return ""
        s, e = node.start_byte, node.end_byte
        if e - s > limit:
            e = s + limit
        return self.src[s:e].decode("utf-8", "replace")

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1 + self.line_offset

    def end_line(self, node: Node) -> int:
        return node.end_point[0] + 1 + self.line_offset

    def line_text(self, lineno: int, limit: int = 160) -> str:
        """Text of an (absolute) line number, cleaned for display."""
        idx = lineno - 1 if self._abs else lineno - 1 - self.line_offset
        lines = self.lines
        if 0 <= idx < len(lines):
            raw = lines[idx][:2000].decode("utf-8", "replace")
            s = clean(raw).strip()
            return s if len(s) <= limit else s[: limit - 1] + "\u2026"
        return ""


def named_children(node: Node) -> List[Node]:
    return [c for c in node.children if c.is_named]


def first_named(node: Node, types: Optional[Iterable[str]] = None) -> Optional[Node]:
    ts = set(types) if types else None
    for c in node.children:
        if c.is_named and (ts is None or c.type in ts):
            return c
    return None


def walk(node: Node, max_nodes: int = 200000, skip: Optional[Set[str]] = None) -> Iterable[Node]:
    """Iterative pre-order traversal (bounded)."""
    stack = [node]
    n = 0
    while stack and n < max_nodes:
        cur = stack.pop()
        n += 1
        yield cur
        if skip and cur is not node and cur.type in skip:
            continue
        ch = cur.children
        if ch:
            stack.extend(reversed(ch))


# ---------------------------------------------------------------------------
# escape decoding (no regex; linear)
# ---------------------------------------------------------------------------
_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", "'": "'", '"': '"', "`": "`", "a": "\a", "b": "\b",
           "f": "\f", "v": "\v", "e": "\x1b", "/": "/", "$": "$", "?": "?"}


def decode_escape(seq: str) -> str:
    """Decode one escape sequence like ``\\x41``, ``\\u{1F600}``, ``\\n``."""
    if not seq.startswith("\\") or len(seq) < 2:
        return seq
    body = seq[1:]
    c = body[0]
    try:
        if c in "xX" and len(body) >= 2:
            return chr(int(body[1:3], 16))
        if c == "u":
            if body.startswith("u{"):
                return chr(int(body[2:].rstrip("}"), 16))
            return chr(int(body[1:5], 16))
        if c == "U":
            return chr(int(body[1:9], 16))
        if c.isdigit() and c not in "89":
            digits = ""
            for ch in body[:3]:
                if ch in "01234567":
                    digits += ch
                else:
                    break
            if digits:
                return chr(int(digits, 8))
        if c in _SIMPLE:
            return _SIMPLE[c]
        if c == "\n":
            return ""
    except (ValueError, OverflowError):
        return seq
    return body


def decode_escapes_in(text: str, limit: int = 100000) -> str:
    """Decode all backslash escapes in a string body (used for grammars that
    do not split escape sequences into their own nodes)."""
    out = []
    i = 0
    n = min(len(text), limit)
    while i < n:
        ch = text[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in "xX":
            seq = text[i:i + 4]
            j = i + 4
        elif nxt == "u" and i + 2 < n and text[i + 2] == "{":
            end = text.find("}", i, min(n, i + 12))
            j = end + 1 if end != -1 else i + 2
            seq = text[i:j]
        elif nxt == "u":
            seq = text[i:i + 6]
            j = i + 6
        elif nxt == "U":
            seq = text[i:i + 10]
            j = i + 10
        elif nxt in "01234567":
            j = i + 2
            while j < min(n, i + 4) and text[j] in "01234567":
                j += 1
            seq = text[i:j]
        else:
            seq = text[i:i + 2]
            j = i + 2
        out.append(decode_escape(seq))
        i = j
    return "".join(out)


class LangSpec:
    name = "base"
    display = "Unknown"

    function_types: Dict[str, str] = {}
    class_types: Dict[str, str] = {}
    call_types: Set[str] = set()
    call_function_field = "function"
    call_args_field = "arguments"
    new_types: Dict[str, str] = {}  # node type -> field holding the constructed type
    loop_types: Set[str] = set()
    branch_types: Set[str] = set()
    try_types: Set[str] = set()
    return_types: Set[str] = set()
    string_types: Set[str] = set()
    string_content_types: Set[str] = {"string_content", "string_fragment"}
    string_escape_types: Set[str] = {"escape_sequence"}
    string_interp_types: Set[str] = {"interpolation", "template_substitution"}
    comment_types: Set[str] = {"comment"}
    identifier_types: Set[str] = {"identifier"}
    self_types: Set[str] = {"this", "self", "super", "base"}
    member_types: Dict[str, Tuple[str, str]] = {}
    subscript_types: Dict[str, Tuple[str, str]] = {}
    wrapper_types: Set[str] = {"parenthesized_expression", "await_expression"}
    assignment_types: Set[str] = set()
    import_types: Set[str] = set()
    kv_types: Set[str] = set()
    binary_types: Set[str] = {"binary_expression"}
    eq_ops: Set[str] = {"==", "===", "!=", "!=="}
    literal_types: Set[str] = set()  # numbers, booleans, null... (non-string constants)
    nested_scope_types: Set[str] = set()  # node types whose bodies are separate scopes (functions, classes)
    global_sources: Dict[str, str] = {}  # variables that always hold untrusted data (PHP superglobals)

    # ------------------------------------------------------------------ names
    def node_name(self, node: Optional[Node], ctx: FileCtx) -> str:
        return ctx.text(node, 256).strip() if node is not None else ""

    def dotted(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        """Normalised dotted name of an expression (``a.b().c`` -> ``a.b.c``),
        or None when it has no static name."""
        segs: List[str] = []
        cur = node
        steps = 0
        while cur is not None and steps < 400:
            steps += 1
            t = cur.type
            if t in self.identifier_types or t in self.self_types:
                segs.append(ctx.text(cur, 200))
                break
            if t in self.member_types:
                of, pf = self.member_types[t]
                prop = cur.child_by_field_name(pf)
                if prop is None:
                    return None
                segs.append(ctx.text(prop, 200))
                cur = cur.child_by_field_name(of)
                if cur is None:  # e.g. Rust `::name` with no path
                    break
                continue
            if t in self.subscript_types:
                of, idf = self.subscript_types[t]
                idx = cur.child_by_field_name(idf) if idf else None
                lit = self.literal_index(idx, ctx)
                if lit is not None:
                    segs.append(lit)
                cur = cur.child_by_field_name(of) if of else first_named(cur)
                continue
            if t in self.call_types:
                cur = cur.child_by_field_name(self.call_function_field)
                continue
            if t in self.new_types:
                cur = cur.child_by_field_name(self.new_types[t])
                continue
            if t in self.wrapper_types:
                cur = self.unwrap_child(cur)
                continue
            extra = self.dotted_extra(cur, ctx)
            if extra is not None:
                segs.append(extra)
                break
            return None
        if not segs:
            return None
        segs.reverse()
        if len(segs) > MAX_DOTTED_SEGS:
            segs = segs[-MAX_DOTTED_SEGS:]
        name = ".".join(s.strip() for s in segs)
        return name.replace("::", ".").replace("->", ".") or None

    def unwrap_child(self, node: Node) -> Optional[Node]:
        return first_named(node)

    def dotted_extra(self, node: Node, ctx: FileCtx) -> Optional[str]:
        return None

    def literal_index(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        if node is None:
            return None
        if node.type in self.string_types:
            v, dyn = self.string_value(node, ctx)
            if not dyn and v and len(v) < 64 and "." not in v and " " not in v:
                return v
        # C#: bracketed_argument_list(argument(string_literal))
        if node.child_count and node.named_child_count == 1:
            inner = first_named(node)
            if inner is not None and inner is not node and inner.type != node.type:
                if inner.type in self.string_types or inner.named_child_count == 1:
                    return self.literal_index(inner, ctx)
        return None

    # ------------------------------------------------------------------ strings
    def string_value(self, node: Node, ctx: FileCtx, depth: int = 0) -> Tuple[str, bool]:
        """(decoded value, is_dynamic). Interpolations become ``{…}``."""
        parts: List[str] = []
        dynamic = False
        saw_content = False
        src = ctx.src
        decode = self.decode_escapes_enabled(node, ctx)
        for c in node.children:
            t = c.type
            if t in self.string_interp_types:
                dynamic = True
                parts.append("{\u2026}")
            elif t in self.string_escape_types:
                parts.append(decode_escape(ctx.text(c, 16)) if decode else ctx.text(c, 16))
                saw_content = True
            elif t in self.string_content_types:
                saw_content = True
                pos = c.start_byte
                end = min(c.end_byte, c.start_byte + 400000)
                for ch in c.children:
                    if ch.start_byte >= end:
                        break
                    if ch.start_byte > pos:
                        parts.append(src[pos:ch.start_byte].decode("utf-8", "replace"))
                    if ch.type in self.string_escape_types:
                        parts.append(decode_escape(ctx.text(ch, 16)) if decode else ctx.text(ch, 16))
                    elif ch.type in self.string_interp_types:
                        dynamic = True
                        parts.append("{\u2026}")
                    else:
                        parts.append(ctx.text(ch, 4000))
                    pos = ch.end_byte
                if pos < end:
                    parts.append(src[pos:end].decode("utf-8", "replace"))
            elif t in self.string_types and depth < 4:
                v, d = self.string_value(c, ctx, depth + 1)
                parts.append(v)
                dynamic = dynamic or d
                saw_content = True
            elif c.is_named and t in self.identifier_types | self.member_types.keys() | self.call_types:
                dynamic = True  # e.g. C "a" MACRO "b" concatenation
        if not saw_content and not dynamic:
            raw = ctx.text(node, 400000)
            return self.strip_quotes(raw), False
        return "".join(parts), dynamic

    def decode_escapes_enabled(self, node: Node, ctx: FileCtx) -> bool:
        return True

    def strip_quotes(self, raw: str) -> str:
        s = raw
        i = 0
        while i < len(s) and i < 4 and s[i].isalpha():  # prefixes r b f u @ $ etc.
            i += 1
        s2 = s[i:].lstrip("@$")
        for q in ('"""', "'''", '"', "'", "`"):
            if s2.startswith(q) and s2.endswith(q) and len(s2) >= 2 * len(q):
                return s2[len(q):len(s2) - len(q)]
        return s

    # ------------------------------------------------------------------ functions / classes
    def func_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return self.node_name(n, ctx) if n is not None else ""

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            return []
        out = []
        for c in named_children(p):
            if c.type in self.comment_types:
                continue
            name = self.param_name(c, ctx)
            if name:
                out.append(ParamInfo(name=name, type=self.param_type(c, ctx), decorators=self.param_decorators(c, ctx)))
        return out

    def param_name(self, node: Node, ctx: FileCtx) -> str:
        if node.type in self.identifier_types:
            return ctx.text(node, 100)
        for f in ("name", "pattern", "declarator"):
            n = node.child_by_field_name(f)
            if n is not None:
                return self.param_name(n, ctx) if n.type not in self.identifier_types else ctx.text(n, 100)
        ids = [c for c in walk(node, 50) if c.type in self.identifier_types]
        return ctx.text(ids[0], 100) if ids else ""

    def param_type(self, node: Node, ctx: FileCtx) -> str:
        t = node.child_by_field_name("type")
        return " ".join(ctx.text(t, 200).split()) if t is not None else ""

    def param_decorators(self, node: Node, ctx: FileCtx) -> List[str]:
        return []

    def func_body(self, node: Node) -> Optional[Node]:
        return node.child_by_field_name("body")

    def func_decorators(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        return []

    def is_async(self, node: Node, ctx: FileCtx) -> bool:
        for c in node.children[:4]:
            if c.type == "async" or ctx.text(c, 10) == "async":
                return True
        return False

    def anon_name(self, node: Node, ctx: FileCtx) -> str:
        """Name an anonymous function from its context."""
        p = node.parent
        hops = 0
        while p is not None and p.type in self.wrapper_types and hops < 4:
            p = p.parent
            hops += 1
        if p is None:
            return "<lambda>"
        for f in ("name", "left", "key", "pattern", "declarator"):
            n = p.child_by_field_name(f)
            if n is not None and n.id != node.id:
                d = self.dotted(n, ctx) or ctx.text(n, 60)
                if d:
                    return d
        if p.type in ("arguments", "argument_list", "argument"):
            call = p.parent if p.type != "argument" else (p.parent.parent if p.parent is not None else None)
            if call is not None and (call.type in self.call_types or call.type in self.new_types):
                fn = call.child_by_field_name(self.call_function_field) if call.type in self.call_types else None
                callee = self.dotted(fn, ctx) if fn is not None else None
                return f"<callback:{callee or '?'}>"
        return "<lambda>"

    def class_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return self.node_name(n, ctx) if n is not None else "<anonymous>"

    def class_bases(self, node: Node, ctx: FileCtx) -> List[str]:
        return []

    def class_decorators(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        return []

    # ------------------------------------------------------------------ calls
    def call_parts(self, node: Node, ctx: FileCtx) -> Tuple[Optional[Node], List[Node], List[Tuple[str, Node]]]:
        if node.type in self.new_types:
            callee = node.child_by_field_name(self.new_types[node.type])
        else:
            callee = node.child_by_field_name(self.call_function_field)
        args_node = node.child_by_field_name(self.call_args_field)
        pos: List[Node] = []
        kws: List[Tuple[str, Node]] = []
        if args_node is not None:
            for c in args_node.children:
                if not c.is_named or c.type in self.comment_types:
                    continue
                kw = self.keyword_arg(c, ctx)
                if kw is not None:
                    kws.append(kw)
                else:
                    pos.append(self.unwrap_arg(c))
        return callee, pos, kws

    def keyword_arg(self, node: Node, ctx: FileCtx) -> Optional[Tuple[str, Node]]:
        return None

    def unwrap_arg(self, node: Node) -> Node:
        return node

    def receiver(self, callee: Optional[Node]) -> Optional[Node]:
        """The object a method is called on (``obj`` in ``obj.m()``)."""
        if callee is None:
            return None
        if callee.type in self.member_types:
            return callee.child_by_field_name(self.member_types[callee.type][0])
        return None

    # ------------------------------------------------------------------ assignments
    def assignments(self, node: Node, ctx: FileCtx) -> List[Tuple[Node, Optional[Node], str]]:
        """(target, value, op) triples for an assignment-like node."""
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None:
            return []
        op = "="
        o = node.child_by_field_name("operator")
        if o is not None:
            op = ctx.text(o, 4)
        elif node.type.startswith("augmented") or "compound" in node.type:
            op = "+="
        return [(left, right, op)]

    def target_names(self, target: Node, ctx: FileCtx) -> List[str]:
        """Names bound by an assignment target (identifiers, a.b members,
        identifiers inside destructuring patterns)."""
        d = None
        if target.type in self.identifier_types or target.type in self.member_types or target.type in self.subscript_types:
            d = self.dotted(target, ctx)
            if d:
                return [d]
        out: List[str] = []
        for c in walk(target, 400, skip=set(self.function_types)):
            if c.type in self.identifier_types or c.type in ("shorthand_property_identifier_pattern",
                                                             "shorthand_property_identifier"):
                p = c.parent
                # skip keys in `{key: value}` patterns: only bind the value side
                if p is not None and p.type in ("pair_pattern",) and p.child_by_field_name("key") is not None \
                        and p.child_by_field_name("key").id == c.id:
                    continue
                if p is not None and p.type in self.member_types:
                    continue
                out.append(ctx.text(c, 100))
        return out

    def declared_types(self, node: Node, ctx: FileCtx) -> List[Tuple[str, str]]:
        """(variable, declared type) pairs from typed declarations."""
        return []

    def loop_binding(self, node: Node, ctx: FileCtx) -> Optional[Tuple[Node, Node]]:
        """(target, iterable) for for-each style loops."""
        return None

    # ------------------------------------------------------------------ imports
    def imports(self, node: Node, ctx: FileCtx) -> List[Tuple[Any, Dict[str, str]]]:
        """List of (ImportInfo, {local_alias: dotted_target})."""
        return []

    # ------------------------------------------------------------------ misc
    def kv(self, node: Node, ctx: FileCtx) -> Optional[Tuple[str, Node]]:
        k = node.child_by_field_name("key") or node.child_by_field_name("name")
        v = node.child_by_field_name("value")
        if k is None or v is None:
            return None
        key = ctx.text(k, 100)
        if k.type in self.string_types:
            key = self.string_value(k, ctx)[0]
        return key.strip(), v

    def comparison(self, node: Node, ctx: FileCtx) -> Optional[Tuple[Node, str, Node]]:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        op = node.child_by_field_name("operator")
        if left is None or right is None:
            return None
        ops = ctx.text(op, 4) if op is not None else ""
        if not ops:
            for c in node.children:
                if not c.is_named:
                    ops = ctx.text(c, 4)
                    break
        if ops in self.eq_ops:
            return left, ops, right
        return None

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        """String building expression (``a + b``, ``f"{x}"``, ``fmt.Sprintf``...)."""
        if node.type in self.binary_types:
            for c in node.children:
                if not c.is_named and ctx.text(c, 3) in ("+", "%", ".", "+="):
                    return True
        return False

    def visit_extra(self, node: Node, ex: Any) -> None:
        """Language-specific facts (entry-point guards, P/Invoke, unsafe blocks)."""
        return None

    def entry_reason(self, fn: Any, ex: Any) -> str:
        """Why a function is an entry point ("" if it is not)."""
        return ""
