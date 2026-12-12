"""Go grammar hooks."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children


class GoSpec(LangSpec):
    name = "go"
    display = "Go"

    function_types = {"function_declaration": "function", "method_declaration": "method", "func_literal": "closure"}
    class_types = {"type_spec": "type"}
    call_types = {"call_expression"}
    new_types = {"composite_literal": "type"}
    loop_types = {"for_statement"}
    branch_types = {"if_statement", "expression_case", "type_case", "communication_case", "default_case"}
    try_types: set = set()
    return_types = {"return_statement"}
    string_types = {"interpreted_string_literal", "raw_string_literal"}
    string_content_types = {"interpreted_string_literal_content", "raw_string_literal_content"}
    identifier_types = {"identifier", "field_identifier", "package_identifier", "type_identifier"}
    self_types: set = set()
    member_types = {"selector_expression": ("operand", "field"), "qualified_type": ("package", "name")}
    subscript_types = {"index_expression": ("operand", "index")}
    wrapper_types = {"parenthesized_expression", "unary_expression", "pointer_type", "generic_type"}
    assignment_types = {"assignment_statement", "short_var_declaration", "var_spec", "const_spec", "range_clause"}
    import_types = {"import_spec"}
    kv_types = {"keyed_element"}
    binary_types = {"binary_expression"}
    literal_types = {"int_literal", "float_literal", "true", "false", "nil", "rune_literal"}

    def unwrap_child(self, node: Node) -> Optional[Node]:
        if node.type == "unary_expression":
            return node.child_by_field_name("operand")
        if node.type == "generic_type":
            return node.child_by_field_name("type")
        return first_named(node)

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return ctx.text(n, 200) if n is not None else ""

    def receiver_type(self, node: Node, ctx: FileCtx) -> str:
        r = node.child_by_field_name("receiver")
        if r is None:
            return ""
        for p in named_children(r):
            t = p.child_by_field_name("type")
            if t is not None:
                return ctx.text(t, 80).lstrip("*")
        return ""

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            return []
        out = []
        for c in named_children(p):
            if c.type not in ("parameter_declaration", "variadic_parameter_declaration"):
                continue
            t = c.child_by_field_name("type")
            typ = " ".join(ctx.text(t, 120).split()) if t is not None else ""
            names = [ctx.text(n, 60) for n in c.children_by_field_name("name")]
            for nm in names:
                out.append(ParamInfo(name=nm, type=typ))
        return out

    def class_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return ctx.text(n, 100) if n is not None else "<type>"

    def class_kind(self, node: Node) -> str:
        t = node.child_by_field_name("type")
        if t is None:
            return "type"
        return {"struct_type": "struct", "interface_type": "interface"}.get(t.type, "type")

    def assignments(self, node: Node, ctx: FileCtx):
        out = []
        if node.type in ("assignment_statement", "short_var_declaration"):
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                return []
            ls = named_children(left) if left.type == "expression_list" else [left]
            rs = named_children(right) if right.type == "expression_list" else [right]
            op = "="
            o = node.child_by_field_name("operator")
            if o is not None:
                op = ctx.text(o, 4)
            if len(rs) == 1 and len(ls) > 1:  # a, err := f()
                for l in ls:
                    if ctx.text(l, 4) != "_":
                        out.append((l, rs[0], op))
            else:
                for l, r in zip(ls, rs):
                    if ctx.text(l, 4) != "_":
                        out.append((l, r, op))
            return out
        if node.type in ("var_spec", "const_spec"):
            names = node.children_by_field_name("name")
            v = node.child_by_field_name("value")
            if v is None:
                return []
            vs = named_children(v) if v.type == "expression_list" else [v]
            if len(vs) == 1:
                return [(n, vs[0], "=") for n in names]
            return [(n, r, "=") for n, r in zip(names, vs)]
        if node.type == "range_clause":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                return []
            ls = named_children(left) if left.type == "expression_list" else [left]
            return [(l, right, "=") for l in ls if ctx.text(l, 4) != "_"]
        return []

    def declared_types(self, node: Node, ctx: FileCtx) -> List[Tuple[str, str]]:
        if node.type == "var_spec":
            t = node.child_by_field_name("type")
            if t is not None:
                return [(ctx.text(n, 60), ctx.text(t, 120)) for n in node.children_by_field_name("name")]
        return []

    def imports(self, node: Node, ctx: FileCtx):
        p = node.child_by_field_name("path")
        if p is None:
            return []
        path = self.string_value(p, ctx)[0]
        n = node.child_by_field_name("name")
        conv = path.rstrip("/").split("/")[-1]
        # gopkg.in/yaml.v3 -> yaml ; github.com/x/y/v2 -> y
        if conv.startswith("v") and conv[1:].isdigit() and "/" in path:
            conv = path.rstrip("/").split("/")[-2]
        conv = conv.split(".")[0].replace("-", "_")
        aliases: Dict[str, str] = {}
        alias = None
        if n is not None:
            alias = ctx.text(n, 60)
            if alias not in ("_", "."):
                aliases[alias] = conv
        else:
            aliases[conv] = conv
        aliases["\x00go:" + (alias if alias and alias not in ("_", ".") else conv)] = path
        return [(ImportInfo(module=path, alias=alias, line=ctx.line(node), kind="import"), aliases)]

    def kv(self, node: Node, ctx: FileCtx):
        if node.type == "keyed_element":
            kids = named_children(node)
            if len(kids) >= 2:
                k = kids[0]
                key = ctx.text(k, 100)
                return key.strip(), kids[-1]
        return None

    def comparison(self, node: Node, ctx: FileCtx):
        return super().comparison(node, ctx)

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            return op is not None and ctx.text(op, 2) == "+"
        if node.type == "call_expression":
            d = self.dotted(node.child_by_field_name("function"), ctx) or ""
            return d in ("fmt.Sprintf", "fmt.Sprint", "fmt.Sprintln", "strings.Join", "strings.Replace", "strings.ReplaceAll")
        return False

    def entry_reason(self, fn: Any, ex: Any) -> str:
        if fn.name == "main" and fn.kind == "function":
            return "program entry point (main)"
        if fn.name == "init" and fn.kind == "function":
            return "package init() (runs before main)"
        return ""
