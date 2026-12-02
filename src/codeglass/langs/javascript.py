"""JavaScript / TypeScript / TSX grammar hooks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children


def _strip_node_prefix(mod: str) -> str:
    return mod[5:] if mod.startswith("node:") else mod


class JavaScriptSpec(LangSpec):
    name = "javascript"
    display = "JavaScript"

    function_types = {"function_declaration": "function", "function_expression": "function", "function": "function",
                      "arrow_function": "arrow", "method_definition": "method", "generator_function_declaration": "function",
                      "generator_function": "function"}
    class_types = {"class_declaration": "class", "class": "class", "abstract_class_declaration": "class",
                   "interface_declaration": "interface", "enum_declaration": "enum"}
    call_types = {"call_expression"}
    new_types = {"new_expression": "constructor"}
    loop_types = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
    branch_types = {"if_statement", "switch_case", "ternary_expression", "catch_clause"}
    try_types = {"try_statement"}
    return_types = {"return_statement", "yield_expression"}
    string_types = {"string", "template_string"}
    string_content_types = {"string_fragment"}
    string_interp_types = {"template_substitution"}
    identifier_types = {"identifier", "property_identifier", "shorthand_property_identifier", "private_property_identifier"}
    self_types = {"this", "super"}
    member_types = {"member_expression": ("object", "property")}
    subscript_types = {"subscript_expression": ("object", "index")}
    wrapper_types = {"parenthesized_expression", "await_expression", "non_null_expression", "as_expression",
                     "satisfies_expression", "type_assertion"}
    assignment_types = {"assignment_expression", "augmented_assignment_expression", "variable_declarator"}
    import_types = {"import_statement", "variable_declarator", "call_expression"}
    kv_types = {"pair", "jsx_attribute"}
    binary_types = {"binary_expression"}
    literal_types = {"number", "true", "false", "null", "undefined", "regex"}

    def unwrap_child(self, node: Node) -> Optional[Node]:
        if node.type in ("as_expression", "satisfies_expression"):
            return node.child(0)
        return first_named(node)

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        if n is not None:
            return ctx.text(n, 200)
        return ""

    def param_name(self, node: Node, ctx: FileCtx) -> str:
        t = node.type
        if t in ("required_parameter", "optional_parameter"):
            p = node.child_by_field_name("pattern")
            if p is not None and p.type == "identifier":
                return ctx.text(p, 100)
            if p is not None:
                return ctx.text(p, 100)
        if t == "assignment_pattern":
            left = node.child_by_field_name("left")
            return ctx.text(left, 100) if left is not None else ""
        if t == "rest_pattern":
            inner = first_named(node)
            return ctx.text(inner, 100) if inner is not None else ""
        if t in ("object_pattern", "array_pattern"):
            return ctx.text(node, 100)
        return super().param_name(node, ctx)

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            single = node.child_by_field_name("parameter")  # x => ...
            return [ParamInfo(name=ctx.text(single, 100))] if single is not None else []
        out = []
        for c in named_children(p):
            if c.type in self.comment_types:
                continue
            name = self.param_name(c, ctx)
            if not name:
                continue
            decos = []
            for d in c.children:
                if d.type == "decorator":
                    decos.append(" ".join(ctx.text(d, 80).lstrip("@").split()))
            out.append(ParamInfo(name=name, type=self.param_type(c, ctx).lstrip(": ").strip(), decorators=decos))
        return out

    def func_decorators(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        """NestJS/Angular: decorators are previous siblings of method_definition in class_body."""
        out = []
        sib = node.prev_named_sibling
        hops = 0
        while sib is not None and sib.type == "decorator" and hops < 10:
            out.append(self._decorator(sib, ctx))
            sib = sib.prev_named_sibling
            hops += 1
        for c in node.children:
            if c.type == "decorator":
                out.append(self._decorator(c, ctx))
        out.reverse()
        return out

    def _decorator(self, d: Node, ctx: FileCtx) -> Tuple[str, List[Node]]:
        expr = first_named(d)
        if expr is not None and expr.type == "call_expression":
            _, pos, _ = self.call_parts(expr, ctx)
            return self.dotted(expr.child_by_field_name("function"), ctx) or "?", pos
        return (self.dotted(expr, ctx) or ctx.text(d, 60).lstrip("@")) if expr is not None else "?", []

    def class_decorators(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        out = [self._decorator(c, ctx) for c in node.children if c.type == "decorator"]
        p = node.parent
        if p is not None and p.type == "export_statement":
            out += [self._decorator(c, ctx) for c in p.children if c.type == "decorator"]
        return out

    def class_bases(self, node: Node, ctx: FileCtx) -> List[str]:
        out = []
        for c in node.children:
            if c.type == "class_heritage":
                for h in named_children(c):
                    if h.type in ("extends_clause", "implements_clause"):
                        out += [ctx.text(x, 80) for x in named_children(h)]
                    else:
                        out.append(ctx.text(h, 80))
        return out

    def assignments(self, node: Node, ctx: FileCtx):
        if node.type == "variable_declarator":
            n = node.child_by_field_name("name")
            v = node.child_by_field_name("value")
            return [(n, v, "=")] if n is not None and v is not None else []
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return []
        op = "="
        if node.type == "augmented_assignment_expression":
            o = node.child_by_field_name("operator")
            op = ctx.text(o, 4) if o is not None else "+="
        return [(left, right, op)]

    def declared_types(self, node: Node, ctx: FileCtx) -> List[Tuple[str, str]]:
        if node.type == "variable_declarator":
            n = node.child_by_field_name("name")
            t = node.child_by_field_name("type")
            if n is not None and t is not None and n.type == "identifier":
                return [(ctx.text(n, 100), ctx.text(t, 200).lstrip(": ").strip())]
        return []

    def loop_binding(self, node: Node, ctx: FileCtx):
        if node.type == "for_in_statement":
            l, r = node.child_by_field_name("left"), node.child_by_field_name("right")
            if l is not None and r is not None:
                return l, r
        return None

    def _require_target(self, call: Node, ctx: FileCtx) -> Optional[str]:
        if call is None or call.type != "call_expression":
            return None
        f = call.child_by_field_name("function")
        if f is None or ctx.text(f, 10) not in ("require", "import"):
            return None
        args = call.child_by_field_name("arguments")
        if args is None:
            return None
        a = first_named(args)
        if a is None or a.type not in self.string_types:
            return None
        v, dyn = self.string_value(a, ctx)
        return None if dyn else _strip_node_prefix(v)

    def imports(self, node: Node, ctx: FileCtx):
        out: List[Tuple[Any, Dict[str, str]]] = []
        line = ctx.line(node)
        if node.type == "import_statement":
            src = node.child_by_field_name("source")
            if src is None:
                return out
            mod = _strip_node_prefix(self.string_value(src, ctx)[0])
            aliases: Dict[str, str] = {}
            names: List[str] = []
            for c in node.children:
                if c.type != "import_clause":
                    continue
                for ic in named_children(c):
                    if ic.type == "identifier":  # default import
                        aliases[ctx.text(ic, 100)] = mod
                        names.append("default")
                    elif ic.type == "namespace_import":
                        idn = first_named(ic, ("identifier",))
                        if idn is not None:
                            aliases[ctx.text(idn, 100)] = mod
                            names.append("*")
                    elif ic.type == "named_imports":
                        for spec in named_children(ic):
                            if spec.type != "import_specifier":
                                continue
                            n = spec.child_by_field_name("name")
                            a = spec.child_by_field_name("alias")
                            nm = ctx.text(n, 100) if n is not None else ""
                            al = ctx.text(a, 100) if a is not None else nm
                            if nm:
                                aliases[al] = f"{mod}.{nm}"
                                names.append(nm if al == nm else f"{nm} as {al}")
            out.append((ImportInfo(module=mod, names=names, line=line, kind="import"), aliases))
        elif node.type == "variable_declarator":
            v = node.child_by_field_name("value")
            n = node.child_by_field_name("name")
            # const x = require('mod') / const { a, b: c } = require('mod') / await import('mod')
            while v is not None and v.type in ("await_expression", "parenthesized_expression"):
                v = first_named(v)
            mod = None
            sub = ""
            if v is not None and v.type == "member_expression":  # require('x').y
                obj = v.child_by_field_name("object")
                mod = self._require_target(obj, ctx)
                if mod:
                    sub = "." + ctx.text(v.child_by_field_name("property"), 100)
            else:
                mod = self._require_target(v, ctx)
            if not mod or n is None:
                return out
            aliases = {}
            names = []
            if n.type == "identifier":
                aliases[ctx.text(n, 100)] = mod + sub
                names.append(sub.lstrip(".") or "default")
            elif n.type == "object_pattern":
                for c in named_children(n):
                    if c.type == "shorthand_property_identifier_pattern":
                        nm = ctx.text(c, 100)
                        aliases[nm] = f"{mod}{sub}.{nm}"
                        names.append(nm)
                    elif c.type == "pair_pattern":
                        k = c.child_by_field_name("key")
                        val = c.child_by_field_name("value")
                        if k is not None and val is not None and val.type == "identifier":
                            aliases[ctx.text(val, 100)] = f"{mod}{sub}.{ctx.text(k, 100)}"
                            names.append(f"{ctx.text(k, 100)} as {ctx.text(val, 100)}")
            out.append((ImportInfo(module=mod, names=names, line=line, kind="require"), aliases))
        elif node.type == "call_expression":
            f = node.child_by_field_name("function")
            if f is not None and f.type == "import":
                mod = self._require_target(node, ctx)
                if mod:
                    out.append((ImportInfo(module=mod, line=line, kind="dynamic-import"), {}))
        return out

    def kv(self, node: Node, ctx: FileCtx):
        if node.type == "jsx_attribute":
            kids = named_children(node)
            if not kids:
                return None
            key = ctx.text(kids[0], 100)
            return (key, kids[1]) if len(kids) > 1 else (key, kids[0])
        return super().kv(node, ctx)

    def comparison(self, node: Node, ctx: FileCtx):
        return super().comparison(node, ctx)

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        if node.type == "template_string":
            return any(c.type == "template_substitution" for c in node.children)
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            return op is not None and ctx.text(op, 2) == "+"
        if node.type == "call_expression":
            f = node.child_by_field_name("function")
            if f is not None and f.type == "member_expression":
                return ctx.text(f.child_by_field_name("property"), 10) in ("concat", "join", "replace")
        return False

    def entry_reason(self, fn: Any, ex: Any) -> str:
        return ""

    def visit_extra(self, node: Node, ex: Any) -> None:
        # module.exports = ... / export function
        if node.type == "export_statement" and getattr(ex.parent(node), "type", "") == "program":
            decl = node.child_by_field_name("declaration")
            if decl is not None and decl.type in self.function_types:
                ex.mark_exported(decl)


class TypeScriptSpec(JavaScriptSpec):
    name = "typescript"
    display = "TypeScript"

    def param_type(self, node: Node, ctx: FileCtx) -> str:
        t = node.child_by_field_name("type")
        return " ".join(ctx.text(t, 200).split()).lstrip(":").strip() if t is not None else ""


class TsxSpec(TypeScriptSpec):
    name = "tsx"
    display = "TypeScript (TSX)"
