"""Ruby grammar hooks (tree-sitter-ruby).

In Ruby almost everything is a ``call``: ``Marshal.load(x)`` and ``a.b`` are
both call nodes, method names have a ``method`` field and the object a
``receiver`` field, and there is no separate member-access node. Request
data comes through the ``params``/``cookies``/``request``/``session`` objects
(Sinatra/Rails), which are treated as global sources, and backticks are a
separate ``subshell`` node recorded as a synthetic command call.
"""

from __future__ import annotations

from typing import Any, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children


class RubySpec(LangSpec):
    name = "ruby"
    display = "Ruby"

    function_types = {"method": "method", "singleton_method": "method"}
    class_types = {"class": "class", "module": "module"}
    call_types = {"call", "command", "command_call", "method_call"}
    call_function_field = "method"
    call_args_field = "arguments"
    new_types: dict = {}
    loop_types = {"while", "until", "for", "do_block"}
    branch_types = {"if", "elsif", "unless", "when", "case", "ternary"}
    try_types = {"begin", "rescue"}
    return_types = {"return"}
    string_types = {"string", "bare_string", "heredoc_body", "string_array"}
    string_content_types = {"string_content", "heredoc_content"}
    string_escape_types = {"escape_sequence"}
    string_interp_types = {"interpolation"}
    comment_types = {"comment"}
    identifier_types = {"identifier", "constant", "instance_variable", "global_variable", "class_variable",
                        "simple_symbol"}
    self_types = {"self"}
    member_types: dict = {}  # a.b is a `call` with no args; handled in dotted()
    subscript_types = {"element_reference": ("object", "")}
    wrapper_types = {"parenthesized_statements", "begin"}
    assignment_types = {"assignment", "operator_assignment"}
    import_types: set = set()
    kv_types = {"pair"}
    binary_types = {"binary"}
    eq_ops = {"==", "===", "!=", "eql?", "equal?"}
    literal_types = {"integer", "float", "true", "false", "nil", "symbol"}

    global_sources = {
        "params": "http", "cookies": "http", "request": "http", "session": "http",
        "ARGV": "argv", "ENV": "env", "gets": "stdin", "STDIN": "stdin",
    }

    def dotted(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        segs: List[str] = []
        cur = node
        # the generic extractor passes the call's `method` identifier as the
        # callee; climb to the enclosing call so the receiver (ERB, Marshal, ...)
        # is part of the name.
        if cur is not None and cur.type in ("identifier", "constant"):
            p = cur.parent
            if p is not None and p.type in self.call_types:
                m = p.child_by_field_name("method")
                if m is not None and m.id == cur.id:
                    cur = p
        steps = 0
        while cur is not None and steps < 200:
            steps += 1
            t = cur.type
            if t in ("identifier", "constant", "instance_variable", "global_variable", "class_variable"):
                segs.append(ctx.text(cur, 200).lstrip("@$"))
                break
            if t == "simple_symbol":
                segs.append(ctx.text(cur, 200).lstrip(":"))
                break
            if t == "self":
                segs.append("self")
                break
            if t in self.call_types:
                m = cur.child_by_field_name("method")
                if m is None:
                    return None
                segs.append(ctx.text(m, 200))
                recv = cur.child_by_field_name("receiver")
                if recv is None:
                    break
                cur = recv
                continue
            if t == "scope_resolution":
                nm = cur.child_by_field_name("name")
                if nm is not None:
                    segs.append(ctx.text(nm, 200))
                cur = cur.child_by_field_name("scope")
                if cur is None:
                    break
                continue
            if t == "element_reference":
                obj = cur.child_by_field_name("object") or first_named(cur)
                cur = obj
                continue
            if t in self.wrapper_types:
                cur = first_named(cur)
                continue
            return None
        if not segs:
            return None
        segs.reverse()
        return ".".join(s.strip() for s in segs if s.strip()) or None

    def string_value(self, node: Node, ctx: FileCtx, depth: int = 0) -> Tuple[str, bool]:
        parts: List[str] = []
        dynamic = False
        saw = False
        for c in node.children:
            t = c.type
            if t in self.string_content_types:
                saw = True
                parts.append(ctx.text(c, 400000))
            elif t in self.string_escape_types:
                from .base import decode_escape
                saw = True
                parts.append(decode_escape(ctx.text(c, 16)))
            elif t in self.string_interp_types:
                dynamic = True
                parts.append("{…}")
            elif c.is_named and t == "string":
                v, d = self.string_value(c, ctx, depth + 1) if depth < 4 else (ctx.text(c, 4000), False)
                parts.append(v)
                dynamic = dynamic or d
                saw = True
        if not saw and not dynamic:
            return self.strip_quotes(ctx.text(node, 400000)), False
        return "".join(parts), dynamic

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return ctx.text(n, 100) if n is not None else ""

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            return []
        out = []
        for c in named_children(p):
            nm = c.child_by_field_name("name") if c.type != "identifier" else c
            name = ctx.text(nm, 100) if nm is not None else ctx.text(c, 100)
            if name:
                out.append(ParamInfo(name=name.lstrip("*&:"), type=""))
        return out

    def func_body(self, node: Node) -> Optional[Node]:
        return node.child_by_field_name("body")

    def class_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return ctx.text(n, 100) if n is not None else "<anon>"

    def call_parts(self, node: Node, ctx: FileCtx):
        callee = node.child_by_field_name("method")
        args_node = node.child_by_field_name("arguments")
        pos: List[Node] = []
        kws: List[Tuple[str, Node]] = []
        if args_node is not None:
            for c in args_node.children:
                if not c.is_named or c.type in self.comment_types:
                    continue
                if c.type == "pair":
                    k = c.child_by_field_name("key")
                    v = c.child_by_field_name("value")
                    if k is not None and v is not None:
                        kws.append((ctx.text(k, 60).strip(": "), v))
                        continue
                pos.append(c)
        # a block argument sometimes carries the real payload; ignore for args
        return callee, pos, kws

    def receiver(self, callee: Optional[Node]) -> Optional[Node]:
        if callee is None:
            return None
        p = callee.parent
        if p is not None and p.type in self.call_types:
            return p.child_by_field_name("receiver")
        return None

    def assignments(self, node: Node, ctx: FileCtx):
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None:
            return []
        op = "="
        if node.type == "operator_assignment":
            o = node.child_by_field_name("operator")
            op = ctx.text(o, 4) if o is not None else "+="
        return [(left, right, op)]

    def target_names(self, target: Node, ctx: FileCtx) -> List[str]:
        if target.type in ("left_assignment_list", "destructured_left_assignment"):
            out = []
            for c in named_children(target):
                d = self.dotted(c, ctx)
                if d:
                    out.append(d)
            return out
        d = self.dotted(target, ctx)
        return [d] if d else []

    def loop_binding(self, node: Node, ctx: FileCtx) -> Optional[Tuple[Node, Node]]:
        if node.type == "for":
            pat = node.child_by_field_name("pattern")
            coll = node.child_by_field_name("value") or node.child_by_field_name("collection")
            if pat is not None and coll is not None:
                return pat, coll
        return None

    def kv(self, node: Node, ctx: FileCtx):
        if node.type == "pair":
            k = node.child_by_field_name("key")
            v = node.child_by_field_name("value")
            if k is None or v is None:
                return None
            key = ctx.text(k, 100).strip(": ")
            if k.type in self.string_types:
                key = self.string_value(k, ctx)[0]
            return key.strip(), v
        return None

    def comparison(self, node: Node, ctx: FileCtx):
        if node.type != "binary":
            return None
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
        if ops in ("==", "!=", "==="):
            return left, ops, right
        return None

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        if node.type == "binary":
            op = node.child_by_field_name("operator")
            return op is not None and ctx.text(op, 2) in ("+", "<<", "%")
        return node.type in ("string", "heredoc_body", "subshell")

    def imports(self, node: Node, ctx: FileCtx):
        return []

    def visit_extra(self, node: Any, ex: Any) -> None:
        t = node.type
        if t == "program":
            ex.add_entry("top-level Ruby code", node)
            return
        if t == "subshell":
            # The backtick command is split by the grammar into string_content +
            # interpolation children; pass them all as args. The `rb.backtick`
            # rule uses sink_args=None (every arg is part of the command line),
            # so a `cmd #{user}` interpolation in any piece is caught.
            ex.add_synthetic_call(node, "`backtick`", [c for c in node.children if c.is_named])
        elif t in self.call_types:
            m = node.child_by_field_name("method")
            if m is not None and ex.ctx.text(m, 20) == "require":
                args = node.child_by_field_name("arguments")
                if args is not None:
                    lit = first_named(args)
                    name = self.string_value(lit, ex.ctx)[0] if lit is not None and lit.type in self.string_types else ""
                    if name:
                        hint = ex.rules.import_hint(name)
                        ex.imports.append(ImportInfo(module=name, line=ex.ctx.line(node), kind="require",
                                                     note=hint.desc if hint else ""))
