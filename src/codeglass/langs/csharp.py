"""C# grammar hooks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children


class CSharpSpec(LangSpec):
    name = "csharp"
    display = "C#"

    function_types = {"method_declaration": "method", "constructor_declaration": "constructor",
                      "local_function_statement": "function", "lambda_expression": "lambda",
                      "anonymous_method_expression": "lambda", "operator_declaration": "method",
                      "destructor_declaration": "method"}
    class_types = {"class_declaration": "class", "struct_declaration": "struct", "interface_declaration": "interface",
                   "record_declaration": "record", "enum_declaration": "enum"}
    call_types = {"invocation_expression"}
    new_types = {"object_creation_expression": "type", "implicit_object_creation_expression": "type"}
    loop_types = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
    branch_types = {"if_statement", "switch_section", "conditional_expression", "catch_clause", "switch_expression_arm"}
    try_types = {"try_statement"}
    return_types = {"return_statement", "yield_statement"}
    string_types = {"string_literal", "verbatim_string_literal", "interpolated_string_expression", "raw_string_literal"}
    string_content_types = {"string_literal_content", "string_content", "raw_string_content"}
    string_interp_types = {"interpolation"}
    identifier_types = {"identifier"}
    self_types = {"this", "base", "this_expression", "base_expression"}
    member_types = {"member_access_expression": ("expression", "name"), "qualified_name": ("qualifier", "name")}
    subscript_types = {"element_access_expression": ("expression", "subscript")}
    wrapper_types = {"parenthesized_expression", "await_expression", "cast_expression", "checked_expression",
                     "postfix_unary_expression"}
    assignment_types = {"assignment_expression", "variable_declarator"}
    import_types = {"using_directive"}
    kv_types = {"assignment_expression", "anonymous_object_member_declarator"}
    binary_types = {"binary_expression"}
    literal_types = {"integer_literal", "real_literal", "boolean_literal", "null_literal", "character_literal"}

    def unwrap_child(self, node: Node) -> Optional[Node]:
        if node.type == "cast_expression":
            return node.child_by_field_name("value")
        return first_named(node)

    def dotted_extra(self, node: Node, ctx: FileCtx) -> Optional[str]:
        if node.type == "generic_name":
            n = first_named(node, ("identifier",))
            return ctx.text(n, 120) if n is not None else None
        if node.type in ("predefined_type",):
            return ctx.text(node, 40)
        if node.type == "member_binding_expression":  # a?.b
            n = node.child_by_field_name("name")
            return ctx.text(n, 120) if n is not None else None
        return None

    def dotted(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        if node is not None and node.type == "conditional_access_expression":
            base = self.dotted(node.child_by_field_name("condition") or first_named(node), ctx)
            last = node.named_children[-1] if node.named_child_count else None
            tail = self.dotted_extra(last, ctx) if last is not None else None
            if base and tail:
                return f"{base}.{tail}"
            return base
        if node is not None and node.type == "member_access_expression":
            n = node.child_by_field_name("name")
            if n is not None and n.type == "generic_name":
                obj = self.dotted(node.child_by_field_name("expression"), ctx)
                g = self.dotted_extra(n, ctx)
                return f"{obj}.{g}" if obj and g else g
        return super().dotted(node, ctx)

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return ctx.text(n, 200) if n is not None else ""

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            return []
        if p.type == "implicit_parameter" or p.type == "identifier":
            return [ParamInfo(name=ctx.text(p, 100))]
        out = []
        for c in named_children(p):
            if c.type == "implicit_parameter":
                out.append(ParamInfo(name=ctx.text(c, 100)))
                continue
            if c.type != "parameter":
                continue
            n = c.child_by_field_name("name")
            t = c.child_by_field_name("type")
            decos = []
            for a in c.children:
                if a.type == "attribute_list":
                    for at in named_children(a):
                        nm = at.child_by_field_name("name")
                        if nm is not None:
                            decos.append(ctx.text(nm, 60))
            if n is not None:
                out.append(ParamInfo(name=ctx.text(n, 100), type=ctx.text(t, 200) if t is not None else "", decorators=decos))
        return out

    def _attributes(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        out = []
        for c in node.children:
            if c.type != "attribute_list":
                continue
            for at in named_children(c):
                if at.type != "attribute":
                    continue
                nm = at.child_by_field_name("name")
                args: List[Node] = []
                for a in at.children:
                    if a.type == "attribute_argument_list":
                        for arg in named_children(a):
                            inner = first_named(arg) if arg.type == "attribute_argument" else arg
                            # named attribute arg (Name = "x"): take the value
                            if arg.type == "attribute_argument" and arg.named_child_count >= 2:
                                inner = arg.named_children[-1]
                            if inner is not None:
                                args.append(inner)
                out.append((ctx.text(nm, 80) if nm is not None else "?", args))
        return out

    def func_decorators(self, node: Node, ctx: FileCtx):
        return self._attributes(node, ctx)

    def class_decorators(self, node: Node, ctx: FileCtx):
        return self._attributes(node, ctx)

    def class_bases(self, node: Node, ctx: FileCtx) -> List[str]:
        for c in node.children:
            if c.type == "base_list":
                return [ctx.text(x, 80) for x in named_children(c)]
        return []

    def is_async(self, node: Node, ctx: FileCtx) -> bool:
        return any(c.type == "modifier" and ctx.text(c, 10) == "async" for c in node.children)

    def keyword_arg(self, node: Node, ctx: FileCtx):
        if node.type == "argument":
            n = node.child_by_field_name("name")
            if n is not None:
                val = node.named_children[-1] if node.named_child_count else None
                if val is not None and val.id != n.id:
                    return ctx.text(n, 60), val
        return None

    def unwrap_arg(self, node: Node) -> Node:
        if node.type == "argument" and node.named_child_count:
            return node.named_children[-1]
        return node

    def call_parts(self, node: Node, ctx: FileCtx):
        callee, pos, kws = super().call_parts(node, ctx)
        if node.type in self.new_types:
            # object initializer { FileName = x } -> treat as keyword args
            init = None
            for c in node.children:
                if c.type == "initializer_expression":
                    init = c
            if init is not None:
                for a in named_children(init):
                    if a.type == "assignment_expression":
                        l = a.child_by_field_name("left")
                        r = a.child_by_field_name("right")
                        if l is not None and r is not None:
                            kws.append((ctx.text(l, 60), r))
        return callee, pos, kws

    def assignments(self, node: Node, ctx: FileCtx):
        if node.type == "variable_declarator":
            n = node.child_by_field_name("name")
            val = None
            for c in node.named_children:
                if n is not None and c.id == n.id:
                    continue
                if c.type in ("bracketed_argument_list",):
                    continue
                val = c
            if val is not None and val.type == "equals_value_clause":
                val = first_named(val)
            return [(n, val, "=")] if n is not None and val is not None else []
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return []
        op = ctx.text(node.child_by_field_name("operator"), 4) if node.child_by_field_name("operator") is not None else "="
        return [(left, right, op)]

    def declared_types(self, node: Node, ctx: FileCtx) -> List[Tuple[str, str]]:
        if node.type == "variable_declaration":
            t = node.child_by_field_name("type")
            if t is None or t.type == "implicit_type":
                return []
            out = []
            for c in named_children(node):
                if c.type == "variable_declarator":
                    n = c.child_by_field_name("name")
                    if n is not None:
                        out.append((ctx.text(n, 100), ctx.text(t, 120)))
            return out
        return []

    def loop_binding(self, node: Node, ctx: FileCtx):
        if node.type == "foreach_statement":
            l = node.child_by_field_name("left")
            r = node.child_by_field_name("right")
            if l is not None and r is not None:
                return l, r
        return None

    def imports(self, node: Node, ctx: FileCtx):
        alias_n = node.child_by_field_name("name")
        target = None
        for c in named_children(node):
            if alias_n is not None and c.id == alias_n.id:
                continue
            if c.type in ("qualified_name", "identifier", "generic_name"):
                target = c
        if target is None:
            return []
        mod = " ".join(ctx.text(target, 200).split())
        is_static = any(ctx.text(c, 8) == "static" for c in node.children if not c.is_named)
        if alias_n is not None:
            al = ctx.text(alias_n, 100)
            return [(ImportInfo(module=mod, alias=al, line=ctx.line(node), kind="using-alias"), {al: mod})]
        return [(ImportInfo(module=mod, line=ctx.line(node), kind="using-static" if is_static else "using"), {})]

    def kv(self, node: Node, ctx: FileCtx):
        if node.type == "assignment_expression":
            l = node.child_by_field_name("left")
            r = node.child_by_field_name("right")
            if l is not None and r is not None:
                d = self.dotted(l, ctx) or ctx.text(l, 100)
                return d.split(".")[-1], r
            return None
        return super().kv(node, ctx)

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        if node.type == "interpolated_string_expression":
            return any(c.type == "interpolation" for c in node.children)
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            return op is not None and ctx.text(op, 2) == "+"
        if node.type == "invocation_expression":
            f = node.child_by_field_name("function")
            d = self.dotted(f, ctx) or ""
            return d.endswith(("String.Format", "string.Format", "string.Concat", "String.Concat"))
        return False

    def visit_extra(self, node: Node, ex: Any) -> None:
        # [DllImport("kernel32.dll")] static extern ... -> native import
        if node.type == "method_declaration":
            for name, args in self._attributes(node, ex.ctx):
                if name in ("DllImport", "LibraryImport") and args:
                    lib = ex.spec.string_value(args[0], ex.ctx)[0] if args[0].type in self.string_types else ex.ctx.text(args[0], 80)
                    fn = self.func_name(node, ex.ctx)
                    ex.add_import(ImportInfo(module=lib, names=[fn], line=ex.ctx.line(node), kind="p/invoke",
                                             note="native function declared with DllImport"), {})

    def entry_reason(self, fn: Any, ex: Any) -> str:
        if fn.name == "Main" and fn.kind == "method":
            return "program entry point (Main)"
        return ""
