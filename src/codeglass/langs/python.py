"""Python grammar hooks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children, walk


class PythonSpec(LangSpec):
    name = "python"
    display = "Python"

    function_types = {"function_definition": "function", "lambda": "lambda"}
    class_types = {"class_definition": "class"}
    call_types = {"call"}
    new_types: Dict[str, str] = {}
    loop_types = {"for_statement", "while_statement", "list_comprehension", "dictionary_comprehension",
                  "set_comprehension", "generator_expression"}
    branch_types = {"if_statement", "elif_clause", "conditional_expression", "case_clause", "except_clause"}
    try_types = {"try_statement"}
    return_types = {"return_statement", "yield"}
    string_types = {"string", "concatenated_string"}
    string_content_types = {"string_content"}
    string_interp_types = {"interpolation"}
    identifier_types = {"identifier"}
    self_types: set = set()
    member_types = {"attribute": ("object", "attribute")}
    subscript_types = {"subscript": ("value", "subscript")}
    wrapper_types = {"parenthesized_expression", "await"}
    assignment_types = {"assignment", "augmented_assignment", "named_expression"}
    import_types = {"import_statement", "import_from_statement", "future_import_statement"}
    kv_types = {"keyword_argument", "pair"}
    binary_types = {"binary_operator", "comparison_operator"}
    eq_ops = {"==", "!=", "is", "in"}
    literal_types = {"integer", "float", "true", "false", "none"}

    def decode_escapes_enabled(self, node: Node, ctx: FileCtx) -> bool:
        first = node.children[0] if node.children else None
        if first is not None and first.type == "string_start":
            pre = ctx.text(first, 8).lower()
            return "r" not in pre
        return True

    def assignments(self, node: Node, ctx: FileCtx):
        if node.type == "named_expression":
            n = node.child_by_field_name("name")
            v = node.child_by_field_name("value")
            return [(n, v, "=")] if n is not None else []
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None:
            return []
        op = "+=" if node.type == "augmented_assignment" else "="
        # chained a = b = value: the right side is another assignment
        if right is not None and right.type == "assignment":
            inner = self.assignments(right, ctx)
            val = inner[-1][1] if inner else right
            return [(left, val, op)] + inner
        if right is None:  # annotated declaration without value: x: int
            return []
        return [(left, right, op)]

    def declared_types(self, node: Node, ctx: FileCtx) -> List[Tuple[str, str]]:
        if node.type == "assignment":
            t = node.child_by_field_name("type")
            left = node.child_by_field_name("left")
            if t is not None and left is not None and left.type == "identifier":
                return [(ctx.text(left, 100), ctx.text(t, 200))]
        return []

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            return []
        out = []
        for c in named_children(p):
            t = c.type
            name, typ = "", ""
            if t == "identifier":
                name = ctx.text(c, 100)
            elif t in ("default_parameter", "typed_parameter", "typed_default_parameter"):
                n = c.child_by_field_name("name") or first_named(c, ("identifier",))
                name = ctx.text(n, 100) if n is not None else ""
                ty = c.child_by_field_name("type")
                typ = ctx.text(ty, 200) if ty is not None else ""
                if t in ("default_parameter", "typed_default_parameter"):
                    dv = c.child_by_field_name("value")
                    if dv is not None and dv.type == "call":  # FastAPI: q: str = Query(...)
                        typ = (typ + " " + ctx.text(dv, 120)).strip()
            elif t in ("list_splat_pattern", "dictionary_splat_pattern"):
                n = first_named(c, ("identifier",))
                name = ctx.text(n, 100) if n is not None else ""
            if name and name not in ("self", "cls"):
                out.append(ParamInfo(name=name, type=" ".join(typ.split())))
        return out

    def func_decorators(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        p = node.parent
        if p is None or p.type != "decorated_definition":
            return []
        out = []
        for c in p.children:
            if c.type != "decorator":
                continue
            expr = first_named(c)
            if expr is None:
                continue
            if expr.type == "call":
                name = self.dotted(expr.child_by_field_name("function"), ctx) or ctx.text(expr, 80)
                _, pos, kws = self.call_parts(expr, ctx)
                out.append((name, pos + [v for _, v in kws]))
            else:
                out.append((self.dotted(expr, ctx) or ctx.text(expr, 80), []))
        return out

    class_decorators = func_decorators

    def is_async(self, node: Node, ctx: FileCtx) -> bool:
        return ctx.text(node, 6) == "async "

    def class_bases(self, node: Node, ctx: FileCtx) -> List[str]:
        sc = node.child_by_field_name("superclasses")
        if sc is None:
            return []
        return [self.dotted(c, ctx) or ctx.text(c, 60) for c in named_children(sc) if c.type != "keyword_argument"]

    def keyword_arg(self, node: Node, ctx: FileCtx) -> Optional[Tuple[str, Node]]:
        if node.type == "keyword_argument":
            n = node.child_by_field_name("name")
            v = node.child_by_field_name("value")
            if n is not None and v is not None:
                return ctx.text(n, 60), v
        return None

    def unwrap_arg(self, node: Node) -> Node:
        if node.type in ("list_splat", "dictionary_splat", "parenthesized_expression"):
            inner = first_named(node)
            return inner if inner is not None else node
        return node

    def loop_binding(self, node: Node, ctx: FileCtx) -> Optional[Tuple[Node, Node]]:
        if node.type == "for_statement":
            l, r = node.child_by_field_name("left"), node.child_by_field_name("right")
            if l is not None and r is not None:
                return l, r
        if node.type == "for_in_clause":
            l, r = node.child_by_field_name("left"), node.child_by_field_name("right")
            if l is not None and r is not None:
                return l, r
        return None

    def imports(self, node: Node, ctx: FileCtx):
        out: List[Tuple[Any, Dict[str, str]]] = []
        line = ctx.line(node)
        if node.type == "import_statement":
            for c in named_children(node):
                if c.type == "dotted_name":
                    mod = ctx.text(c, 200)
                    out.append((ImportInfo(module=mod, line=line), {mod.split(".")[0]: mod.split(".")[0]}))
                elif c.type == "aliased_import":
                    n = c.child_by_field_name("name")
                    a = c.child_by_field_name("alias")
                    mod = ctx.text(n, 200)
                    al = ctx.text(a, 100)
                    out.append((ImportInfo(module=mod, alias=al, line=line), {al: mod}))
        elif node.type == "import_from_statement":
            m = node.child_by_field_name("module_name")
            mod = ctx.text(m, 200) if m is not None else ""
            names: List[str] = []
            aliases: Dict[str, str] = {}
            star = False
            for c in node.children:
                if m is not None and c.id == m.id:
                    continue
                if c.type == "dotted_name":
                    nm = ctx.text(c, 100)
                    names.append(nm)
                    aliases[nm.split(".")[-1]] = f"{mod}.{nm}" if mod else nm
                elif c.type == "aliased_import":
                    n = c.child_by_field_name("name")
                    a = c.child_by_field_name("alias")
                    nm = ctx.text(n, 100)
                    al = ctx.text(a, 100)
                    names.append(f"{nm} as {al}")
                    aliases[al] = f"{mod}.{nm}" if mod else nm
                elif c.type == "wildcard_import":
                    star = True
                    names.append("*")
            info = ImportInfo(module=mod.lstrip("."), names=names, line=line, kind="from-import")
            if star:
                aliases["*" + mod] = mod
            out.append((info, aliases))
        return out

    def kv(self, node: Node, ctx: FileCtx):
        if node.type == "keyword_argument":
            n = node.child_by_field_name("name")
            v = node.child_by_field_name("value")
            return (ctx.text(n, 60), v) if n is not None and v is not None else None
        return super().kv(node, ctx)

    def comparison(self, node: Node, ctx: FileCtx):
        if node.type != "comparison_operator":
            return None
        kids = named_children(node)
        ops = [ctx.text(c, 6) for c in node.children if not c.is_named]
        if len(kids) == 2 and ops and ops[0] in ("==", "!="):
            return kids[0], ops[0], kids[1]
        return None

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        if node.type == "binary_operator":
            op = node.child_by_field_name("operator")
            return op is not None and ctx.text(op, 2) in ("+", "%")
        if node.type == "string":
            return any(c.type == "interpolation" for c in node.children)
        if node.type == "call":
            f = node.child_by_field_name("function")
            return f is not None and f.type == "attribute" and ctx.text(f.child_by_field_name("attribute"), 10) in ("format", "join")
        return False

    def visit_extra(self, node: Node, ex: Any) -> None:
        # if __name__ == "__main__":
        if node.type == "if_statement" and getattr(ex.parent(node), "type", "") == "module":
            cond = node.child_by_field_name("condition")
            if cond is not None and "__name__" in ex.ctx.text(cond, 80) and "__main__" in ex.ctx.text(cond, 80):
                ex.add_entry(f"if __name__ == '__main__' block (line {ex.ctx.line(node)})", node)

    def entry_reason(self, fn: Any, ex: Any) -> str:
        if fn.name == "main" and fn.parent_class is None:
            return "main() function"
        if fn.name in ("lambda_handler", "handler") and fn.parent_class is None and len(fn.params) == 2:
            return "serverless handler"
        return ""
