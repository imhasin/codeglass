"""Rust grammar hooks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children, walk


class RustSpec(LangSpec):
    name = "rust"
    display = "Rust"

    function_types = {"function_item": "function", "closure_expression": "closure"}
    class_types = {"struct_item": "struct", "enum_item": "enum", "trait_item": "trait", "impl_item": "impl",
                   "union_item": "union", "mod_item": "module"}
    call_types = {"call_expression"}
    new_types = {"struct_expression": "name"}
    loop_types = {"for_expression", "while_expression", "loop_expression"}
    branch_types = {"if_expression", "match_arm", "else_clause"}
    try_types: set = set()
    return_types = {"return_expression"}
    string_types = {"string_literal", "raw_string_literal"}
    string_content_types = {"string_content"}
    identifier_types = {"identifier", "field_identifier", "type_identifier", "primitive_type", "crate", "super"}
    self_types = {"self"}
    member_types = {"field_expression": ("value", "field"), "scoped_identifier": ("path", "name"),
                    "scoped_type_identifier": ("path", "name")}
    subscript_types = {"index_expression": ("", "")}
    wrapper_types = {"parenthesized_expression", "reference_expression", "try_expression", "await_expression",
                     "generic_function", "unary_expression", "generic_type", "type_cast_expression"}
    assignment_types = {"let_declaration", "assignment_expression", "compound_assignment_expr"}
    import_types = {"use_declaration", "extern_crate_declaration"}
    kv_types = {"field_initializer"}
    binary_types = {"binary_expression"}
    literal_types = {"integer_literal", "float_literal", "boolean_literal", "char_literal"}

    def unwrap_child(self, node: Node) -> Optional[Node]:
        if node.type == "reference_expression":
            return node.child_by_field_name("value")
        if node.type == "generic_function":
            return node.child_by_field_name("function")
        if node.type == "generic_type":
            return node.child_by_field_name("type")
        if node.type == "type_cast_expression":
            return node.child_by_field_name("value")
        return first_named(node)

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return ctx.text(n, 200) if n is not None else ""

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            return []
        out = []
        for c in named_children(p):
            if c.type == "parameter":
                pat = c.child_by_field_name("pattern")
                t = c.child_by_field_name("type")
                name = ctx.text(pat, 100) if pat is not None else ""
                if pat is not None and pat.type not in ("identifier",):
                    ids = [x for x in walk(pat, 50) if x.type == "identifier"]
                    name = ctx.text(ids[-1], 100) if ids else name
                out.append(ParamInfo(name=name, type=" ".join(ctx.text(t, 160).split()) if t is not None else ""))
            elif c.type in ("identifier",):  # closure |x|
                out.append(ParamInfo(name=ctx.text(c, 100)))
            elif c.type == "closure_parameters":
                pass
        if node.type == "closure_expression":
            out = [ParamInfo(name=ctx.text(x, 60)) for x in named_children(p) if x.type == "identifier"] or out
        return out

    def func_decorators(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        """#[get("/x")] attribute items preceding the function."""
        out = []
        sib = node.prev_named_sibling
        hops = 0
        while sib is not None and sib.type in ("attribute_item", "line_comment", "block_comment") and hops < 12:
            hops += 1
            if sib.type == "attribute_item":
                attr = first_named(sib, ("attribute",))
                if attr is not None:
                    nm = first_named(attr)
                    name = self.dotted(nm, ctx) or ctx.text(nm, 60) if nm is not None else "?"
                    args: List[Node] = []
                    tt = attr.child_by_field_name("arguments")
                    if tt is not None:
                        args = [x for x in named_children(tt) if x.type in self.string_types]
                    out.append((name, args))
            sib = sib.prev_named_sibling
        out.reverse()
        return out

    class_decorators = func_decorators

    def is_async(self, node: Node, ctx: FileCtx) -> bool:
        for c in node.children:
            if c.type == "function_modifiers":
                return "async" in ctx.text(c, 40)
        return False

    def class_name(self, node: Node, ctx: FileCtx) -> str:
        if node.type == "impl_item":
            t = node.child_by_field_name("type")
            tr = node.child_by_field_name("trait")
            base = ctx.text(t, 80) if t is not None else "?"
            return f"impl {ctx.text(tr, 60)} for {base}" if tr is not None else base
        n = node.child_by_field_name("name")
        return ctx.text(n, 100) if n is not None else "<anonymous>"

    def assignments(self, node: Node, ctx: FileCtx):
        if node.type == "let_declaration":
            pat = node.child_by_field_name("pattern")
            v = node.child_by_field_name("value")
            return [(pat, v, "=")] if pat is not None and v is not None else []
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return []
        return [(left, right, "+=" if node.type == "compound_assignment_expr" else "=")]

    def declared_types(self, node: Node, ctx: FileCtx) -> List[Tuple[str, str]]:
        if node.type == "let_declaration":
            pat = node.child_by_field_name("pattern")
            t = node.child_by_field_name("type")
            if pat is not None and t is not None and pat.type == "identifier":
                return [(ctx.text(pat, 60), ctx.text(t, 120))]
        return []

    def loop_binding(self, node: Node, ctx: FileCtx):
        if node.type == "for_expression":
            p = node.child_by_field_name("pattern")
            v = node.child_by_field_name("value")
            if p is not None and v is not None:
                return p, v
        return None

    def _use_tree(self, node: Node, prefix: List[str], ctx: FileCtx, out: Dict[str, str], depth: int = 0) -> None:
        if node is None or depth > 12:
            return
        t = node.type
        if t in ("identifier", "crate", "super", "self"):
            nm = ctx.text(node, 60)
            if nm == "self" and prefix:
                out[prefix[-1]] = ".".join(prefix)
            else:
                out[nm] = ".".join(prefix + [nm])
        elif t == "scoped_identifier":
            full = (self.dotted(node, ctx) or ctx.text(node, 200).replace("::", ".")).split(".")
            out[full[-1]] = ".".join(prefix + full)
        elif t == "use_as_clause":
            p = node.child_by_field_name("path")
            a = node.child_by_field_name("alias")
            if p is not None and a is not None:
                full = (self.dotted(p, ctx) or ctx.text(p, 200).replace("::", ".")).split(".")
                out[ctx.text(a, 60)] = ".".join(prefix + full)
        elif t == "scoped_use_list":
            p = node.child_by_field_name("path")
            lst = node.child_by_field_name("list")
            pre = prefix + ((self.dotted(p, ctx) or ctx.text(p, 200).replace("::", ".")).split(".") if p is not None else [])
            if lst is not None:
                for c in named_children(lst):
                    self._use_tree(c, pre, ctx, out, depth + 1)
        elif t == "use_list":
            for c in named_children(node):
                self._use_tree(c, prefix, ctx, out, depth + 1)
        elif t == "use_wildcard":
            p = first_named(node)
            if p is not None:
                mod = ".".join(prefix + (self.dotted(p, ctx) or ctx.text(p, 200).replace("::", ".")).split("."))
                out["*" + mod] = mod

    def imports(self, node: Node, ctx: FileCtx):
        if node.type == "extern_crate_declaration":
            n = node.child_by_field_name("name")
            return [(ImportInfo(module=ctx.text(n, 80), line=ctx.line(node), kind="extern crate"), {})] if n is not None else []
        arg = node.child_by_field_name("argument")
        if arg is None:
            return []
        aliases: Dict[str, str] = {}
        self._use_tree(arg, [], ctx, aliases)
        mod = " ".join(ctx.text(arg, 200).split())
        return [(ImportInfo(module=mod, line=ctx.line(node), kind="use"), aliases)]

    def kv(self, node: Node, ctx: FileCtx):
        if node.type == "field_initializer":
            f = node.child_by_field_name("field")
            v = node.child_by_field_name("value")
            if f is not None and v is not None:
                return ctx.text(f, 60), v
        return None

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        if node.type == "macro_invocation":
            m = node.child_by_field_name("macro")
            return m is not None and ctx.text(m, 20) in ("format", "concat")
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            return op is not None and ctx.text(op, 2) == "+"
        return False

    def visit_extra(self, node: Node, ex: Any) -> None:
        if node.type == "unsafe_block":
            ex.note_unsafe(node)
        if node.type == "macro_invocation":
            m = node.child_by_field_name("macro")
            name = ex.ctx.text(m, 40) if m is not None else ""
            if name in ("include_bytes", "include_str"):
                ex.add_macro_tag(node, "fs-read", f"{name}! embeds a file into the binary at compile time")
            elif name in ("asm", "global_asm"):
                ex.add_macro_tag(node, "memory", f"{name}! inline assembly")

    def entry_reason(self, fn: Any, ex: Any) -> str:
        if fn.name == "main" and fn.kind == "function" and fn.parent_class is None:
            return "program entry point (main)"
        return ""
