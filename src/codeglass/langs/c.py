"""C / C++ grammar hooks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children, walk

_DECLARATOR_WRAPPERS = ("pointer_declarator", "array_declarator", "parenthesized_declarator", "reference_declarator",
                        "init_declarator", "attributed_declarator", "function_declarator")


def _decl_ident(node: Optional[Node], ctx: FileCtx) -> Tuple[str, Optional[Node]]:
    """Dig the identifier out of nested C declarators (char **argv[]...)."""
    cur = node
    hops = 0
    while cur is not None and hops < 64:
        hops += 1
        if cur.type in ("identifier", "field_identifier", "type_identifier", "destructor_name", "operator_name"):
            return ctx.text(cur, 120), cur
        if cur.type in ("qualified_identifier", "template_function"):
            return " ".join(ctx.text(cur, 200).split()), cur
        nxt = cur.child_by_field_name("declarator")
        if nxt is None:
            nxt = first_named(cur)
        cur = nxt
    return "", None


class CSpec(LangSpec):
    name = "c"
    display = "C"

    function_types = {"function_definition": "function"}
    class_types = {"struct_specifier": "struct", "union_specifier": "union", "enum_specifier": "enum"}
    call_types = {"call_expression"}
    loop_types = {"for_statement", "while_statement", "do_statement"}
    branch_types = {"if_statement", "case_statement", "conditional_expression"}
    try_types: set = set()
    return_types = {"return_statement"}
    string_types = {"string_literal", "concatenated_string", "raw_string_literal"}
    string_content_types = {"string_content", "raw_string_content"}
    identifier_types = {"identifier", "field_identifier"}
    self_types = {"this"}
    member_types = {"field_expression": ("argument", "field")}
    subscript_types = {"subscript_expression": ("argument", "index")}
    wrapper_types = {"parenthesized_expression", "pointer_expression", "cast_expression"}
    assignment_types = {"assignment_expression", "init_declarator"}
    import_types = {"preproc_include"}
    kv_types = {"initializer_pair"}
    binary_types = {"binary_expression"}
    literal_types = {"number_literal", "char_literal", "true", "false", "null", "nullptr"}

    def unwrap_child(self, node: Node) -> Optional[Node]:
        if node.type == "cast_expression":
            return node.child_by_field_name("value")
        if node.type == "pointer_expression":
            return node.child_by_field_name("argument")
        return first_named(node)

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        name, _ = _decl_ident(node.child_by_field_name("declarator"), ctx)
        return name

    def _func_declarator(self, node: Node) -> Optional[Node]:
        cur = node.child_by_field_name("declarator")
        hops = 0
        while cur is not None and cur.type != "function_declarator" and hops < 16:
            cur = cur.child_by_field_name("declarator")
            hops += 1
        return cur

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        fd = self._func_declarator(node)
        if fd is None:
            return []
        plist = fd.child_by_field_name("parameters")
        if plist is None:
            return []
        out = []
        for c in named_children(plist):
            if c.type not in ("parameter_declaration", "optional_parameter_declaration"):
                continue
            name, _ = _decl_ident(c.child_by_field_name("declarator"), ctx)
            t = c.child_by_field_name("type")
            ptr = ctx.text(c.child_by_field_name("declarator"), 100).count("*") if c.child_by_field_name("declarator") is not None else 0
            typ = (ctx.text(t, 100) if t is not None else "") + ("*" * ptr)
            if name:
                out.append(ParamInfo(name=name, type=typ))
        return out

    def class_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        if n is not None:
            return ctx.text(n, 120)
        p = node.parent
        if p is not None and p.type == "type_definition":  # typedef struct {...} T;
            d = p.child_by_field_name("declarator")
            if d is not None:
                return ctx.text(d, 120)
        return "<anonymous>"

    def assignments(self, node: Node, ctx: FileCtx):
        if node.type == "init_declarator":
            d = node.child_by_field_name("declarator")
            v = node.child_by_field_name("value")
            if d is None or v is None:
                return []
            name, ident = _decl_ident(d, ctx)
            return [(ident, v, "=")] if ident is not None else []
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return []
        op = ctx.text(node.child_by_field_name("operator"), 4) if node.child_by_field_name("operator") is not None else "="
        while left is not None and left.type in ("pointer_expression", "parenthesized_expression"):
            left = left.child_by_field_name("argument") or first_named(left)
        if left is None:
            return []
        return [(left, right, op)]

    def declared_types(self, node: Node, ctx: FileCtx) -> List[Tuple[str, str]]:
        if node.type == "declaration":
            t = node.child_by_field_name("type")
            if t is None:
                return []
            out = []
            for d in node.children_by_field_name("declarator"):
                name, _ = _decl_ident(d, ctx)
                if name:
                    out.append((name, ctx.text(t, 100)))
            return out
        return []

    def imports(self, node: Node, ctx: FileCtx):
        p = node.child_by_field_name("path")
        if p is None:
            return []
        mod = ctx.text(p, 200).strip().strip("<>\"")
        return [(ImportInfo(module=mod, line=ctx.line(node), kind="include"), {})]

    def kv(self, node: Node, ctx: FileCtx):
        if node.type == "initializer_pair":
            d = node.child_by_field_name("designator")
            v = node.child_by_field_name("value")
            if d is not None and v is not None:
                return ctx.text(d, 100).lstrip("."), v
        return None

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        return False

    def entry_reason(self, fn: Any, ex: Any) -> str:
        n = fn.name
        if n in ("main", "wmain", "_tmain"):
            return "program entry point (main)"
        if n in ("WinMain", "wWinMain", "_tWinMain"):
            return "Windows GUI entry point (WinMain)"
        if n == "DllMain":
            return "DLL entry point (runs when the DLL is loaded)"
        if n in ("_init", "__attribute__((constructor))"):
            return "library constructor"
        return ""

    def visit_extra(self, node: Node, ex: Any) -> None:
        # __attribute__((constructor)) functions run when a shared object is loaded
        if node.type == "function_definition":
            txt = ex.ctx.text(node, 200)
            if "__attribute__" in txt and "constructor" in txt.split("{", 1)[0]:
                ex.add_entry(f"constructor function at line {ex.ctx.line(node)} (runs on library load)", node)


def _ptype(ex: Any, node: Node) -> str:
    p = ex.parent(node)
    return p.type if p is not None else ""


class CppSpec(CSpec):
    name = "cpp"
    display = "C++"

    def visit_extra(self, node: Node, ex: Any) -> None:
        super().visit_extra(node, ex)
        # `std::ifstream in(path);` / `Runner r{"x"};` construct objects without a call node
        # most vexing parse: inside a function body `std::ifstream in(path);` is parsed as a function
        # declaration whose "parameters" are really the constructor arguments
        if node.type == "declaration" and _ptype(ex, node) == "compound_statement":
            d = node.child_by_field_name("declarator")
            t = node.child_by_field_name("type")
            if d is not None and t is not None and d.type == "function_declarator":
                plist = d.child_by_field_name("parameters")
                args = []
                ok = plist is not None
                for prm in (plist.children if plist is not None else []):
                    if not prm.is_named:
                        continue
                    kids = [c for c in prm.children if c.is_named]
                    if prm.type == "parameter_declaration" and len(kids) == 1 and kids[0].type == "type_identifier":
                        args.append(kids[0])
                    else:
                        ok = False
                        break
                if ok:
                    raw = " ".join(ex.ctx.text(t, 200).split())
                    ex.add_synthetic_call(node, raw, args)
        if node.type == "init_declarator":
            v = node.child_by_field_name("value")
            decl = ex.parent(node)
            if v is not None and v.type in ("argument_list", "initializer_list") and decl is not None and \
                    decl.type in ("declaration", "field_declaration"):
                t = decl.child_by_field_name("type")
                if t is not None:
                    raw = " ".join(ex.ctx.text(t, 200).split())
                    ex.add_synthetic_call(node, raw, [c for c in v.children if c.is_named and c.type != "comment"])

    function_types = {"function_definition": "function", "lambda_expression": "lambda"}
    class_types = {"struct_specifier": "struct", "union_specifier": "union", "enum_specifier": "enum",
                   "class_specifier": "class"}
    call_types = {"call_expression"}
    new_types = {"new_expression": "type"}
    try_types = {"try_statement"}
    branch_types = {"if_statement", "case_statement", "conditional_expression", "catch_clause"}
    loop_types = {"for_statement", "while_statement", "do_statement", "for_range_loop"}
    member_types = {"field_expression": ("argument", "field"), "qualified_identifier": ("scope", "name")}
    identifier_types = {"identifier", "field_identifier", "namespace_identifier", "type_identifier"}
    wrapper_types = {"parenthesized_expression", "pointer_expression", "cast_expression", "template_function",
                     "static_cast_expression"}

    def unwrap_child(self, node: Node) -> Optional[Node]:
        if node.type == "template_function":
            return node.child_by_field_name("name")
        return super().unwrap_child(node)

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        if node.type == "lambda_expression":
            d = node.child_by_field_name("declarator")
            if d is None:
                return []
            plist = d.child_by_field_name("parameters")
            out = []
            if plist is not None:
                for c in named_children(plist):
                    name, _ = _decl_ident(c.child_by_field_name("declarator"), ctx)
                    if name:
                        out.append(ParamInfo(name=name))
            return out
        return super().func_params(node, ctx)

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        if node.type == "lambda_expression":
            return ""
        return super().func_name(node, ctx)

    def class_bases(self, node: Node, ctx: FileCtx) -> List[str]:
        for c in node.children:
            if c.type == "base_class_clause":
                return [ctx.text(x, 80) for x in named_children(c) if x.type not in ("access_specifier",)]
        return []

    def loop_binding(self, node: Node, ctx: FileCtx):
        if node.type == "for_range_loop":
            d = node.child_by_field_name("declarator")
            r = node.child_by_field_name("right")
            if d is not None and r is not None:
                return d, r
        return None
