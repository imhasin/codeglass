"""PHP grammar hooks (tree-sitter-php, the ``php`` dialect that also accepts
inline HTML between ``?>`` and ``<?php``).

PHP differs from the other grammars in a few ways the generic extractor
needs help with:

* method calls (``$db->query($q)``) have no ``function`` field; the callee
  is the ``name`` child and the receiver is ``object``;
* ``include``/``require``/``echo``/``print``/backticks and ``(int)`` casts are
  language constructs, not calls, so they are recorded as synthetic calls;
* request data lives in superglobals (``$_GET``) that are plain variables,
  so they are declared as global sources.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children

CALL_NAME_PARENTS = ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression")
INCLUDE_TYPES = {
    "include_expression": "include",
    "include_once_expression": "include_once",
    "require_expression": "require",
    "require_once_expression": "require_once",
}
INT_CASTS = ("int", "integer", "bool", "boolean", "float", "double", "real")


class PhpSpec(LangSpec):
    name = "php"
    display = "PHP"

    function_types = {"function_definition": "function", "method_declaration": "method",
                      "anonymous_function": "closure", "anonymous_function_creation_expression": "closure",
                      "arrow_function": "closure"}
    class_types = {"class_declaration": "class", "interface_declaration": "interface", "trait_declaration": "trait",
                   "enum_declaration": "enum"}
    call_types = {"function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
                  "scoped_call_expression"}
    call_function_field = "function"
    new_types = {"object_creation_expression": ""}
    loop_types = {"foreach_statement", "for_statement", "while_statement", "do_statement"}
    branch_types = {"if_statement", "else_if_clause", "case_statement", "conditional_expression", "match_conditional_expression"}
    try_types = {"try_statement"}
    return_types = {"return_statement"}
    string_types = {"string", "encapsed_string", "heredoc", "nowdoc"}
    string_content_types = {"string_content", "string_value", "heredoc_body", "nowdoc_body", "nowdoc_string"}
    string_escape_types = {"escape_sequence"}
    string_interp_types = {"variable_name", "subscript_expression", "member_access_expression", "dynamic_variable_name"}
    comment_types = {"comment"}
    identifier_types = {"variable_name", "name"}
    self_types: set = set()
    member_types = {"member_access_expression": ("object", "name"),
                    "nullsafe_member_access_expression": ("object", "name"),
                    "scoped_property_access_expression": ("scope", "name")}
    subscript_types = {"subscript_expression": ("", "")}
    wrapper_types = {"parenthesized_expression", "argument", "reference_modifier", "error_suppression_expression"}
    assignment_types = {"assignment_expression", "augmented_assignment_expression", "reference_assignment_expression"}
    import_types = {"namespace_use_clause"}
    kv_types = {"array_element_initializer", "property_element", "const_element"}
    binary_types = {"binary_expression"}
    eq_ops = {"==", "===", "!=", "!==", "<>"}
    literal_types = {"integer", "float", "boolean", "null"}

    # superglobals: plain variables that always hold request data
    global_sources: Dict[str, str] = {
        "$_GET": "http", "$_POST": "http", "$_REQUEST": "http", "$_COOKIE": "http", "$_FILES": "http",
        "$HTTP_RAW_POST_DATA": "http", "$HTTP_GET_VARS": "http", "$HTTP_POST_VARS": "http", "$HTTP_COOKIE_VARS": "http",
        "$argv": "argv", "$_ENV": "env",
    }

    # ------------------------------------------------------------------ names
    def dotted(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        segs: List[str] = []
        cur = node
        steps = 0
        while cur is not None and steps < 200:
            steps += 1
            t = cur.type
            if t == "name":
                p = cur.parent
                if p is not None and p.type in CALL_NAME_PARENTS:
                    nm = p.child_by_field_name("name")
                    if nm is not None and nm.id == cur.id:
                        segs.append(ctx.text(cur, 200))
                        cur = p.child_by_field_name("object") or p.child_by_field_name("scope")
                        continue
                segs.append(ctx.text(cur, 200))
                break
            if t == "variable_name":
                segs.append(ctx.text(cur, 200))
                break
            if t in ("qualified_name", "namespace_name", "relative_scope"):
                txt = ctx.text(cur, 300).strip().lstrip("\\").replace("\\", ".")
                if txt in ("self", "static"):
                    txt = "self"
                elif txt == "parent":
                    txt = "base"
                segs.append(txt)
                break
            if t in self.member_types or t in CALL_NAME_PARENTS:
                nm = cur.child_by_field_name("name")
                if nm is None or nm.type not in ("name", "variable_name"):
                    return None
                segs.append(ctx.text(nm, 200))
                cur = cur.child_by_field_name("object") or cur.child_by_field_name("scope")
                continue
            if t == "subscript_expression":
                kids = named_children(cur)
                if not kids:
                    return None
                if len(kids) > 1:
                    lit = self.literal_index(kids[1], ctx)
                    if lit is not None:
                        segs.append(lit)
                cur = kids[0]
                continue
            if t == "function_call_expression":
                cur = cur.child_by_field_name("function")
                continue
            if t == "object_creation_expression":
                cur = first_named(cur, ("name", "qualified_name"))
                continue
            if t in self.wrapper_types:
                cur = first_named(cur)
                continue
            return None
        if not segs:
            return None
        segs.reverse()
        return ".".join(s.strip() for s in segs if s.strip()) or None

    def literal_index(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        if node is None:
            return None
        if node.type in self.string_types:
            v, dyn = self.string_value(node, ctx)
            if not dyn and v and len(v) < 64 and "." not in v and " " not in v:
                return v
        if node.type == "integer":
            return ctx.text(node, 20)
        return None

    # ------------------------------------------------------------------ strings
    def string_value(self, node: Node, ctx: FileCtx, depth: int = 0) -> Tuple[str, bool]:
        parts: List[str] = []
        dynamic = False
        saw = False
        single = node.type in ("string", "nowdoc")
        for c in node.children:
            t = c.type
            if t in self.string_content_types:
                saw = True
                if c.children and t in ("heredoc_body", "nowdoc_body"):
                    v, d = self.string_value(c, ctx, depth + 1) if depth < 3 else (ctx.text(c, 400000), False)
                    parts.append(v)
                    dynamic = dynamic or d
                else:
                    parts.append(ctx.text(c, 400000))
            elif t in self.string_escape_types:
                saw = True
                raw = ctx.text(c, 16)
                if single:
                    parts.append(raw[1:] if raw in ("\\\\", "\\'") else raw)
                else:
                    from .base import decode_escape
                    parts.append(decode_escape(raw))
            elif c.is_named and t not in ("heredoc_start", "heredoc_end", "nowdoc_start", "nowdoc_end"):
                dynamic = True
                parts.append("{…}")
        if not saw and not dynamic:
            return self.strip_quotes(ctx.text(node, 400000)), False
        return "".join(parts), dynamic

    # ------------------------------------------------------------------ functions / classes
    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        p = node.child_by_field_name("parameters")
        if p is None:
            return []
        out = []
        for c in named_children(p):
            if c.type not in ("simple_parameter", "variadic_parameter", "property_promotion_parameter"):
                continue
            n = c.child_by_field_name("name")
            if n is None:
                continue
            out.append(ParamInfo(name=ctx.text(n, 100), type=self.param_type(c, ctx)))
        return out

    def func_decorators(self, node: Node, ctx: FileCtx) -> List[Tuple[str, List[Node]]]:
        out: List[Tuple[str, List[Node]]] = []
        for c in node.children:
            if c.type == "attribute_list":
                for a in (x for x in c.children if x.is_named):
                    for attr in (x for x in a.children if x.type == "attribute"):
                        nm = first_named(attr, ("name", "qualified_name"))
                        if nm is not None:
                            args = attr.child_by_field_name("parameters")
                            out.append((ctx.text(nm, 120).replace("\\", "."),
                                        [first_named(x) or x for x in named_children(args)] if args is not None else []))
        return out

    def class_bases(self, node: Node, ctx: FileCtx) -> List[str]:
        out = []
        for c in node.children:
            if c.type in ("base_clause", "class_interface_clause"):
                out += [ctx.text(n, 100).replace("\\", ".") for n in named_children(c)]
        return out

    # ------------------------------------------------------------------ calls
    def call_parts(self, node: Node, ctx: FileCtx):
        t = node.type
        if t == "function_call_expression":
            callee = node.child_by_field_name("function")
        elif t == "object_creation_expression":
            callee = first_named(node, ("name", "qualified_name"))
        else:
            callee = node.child_by_field_name("name")
        args_node = node.child_by_field_name("arguments") or first_named(node, ("arguments",))
        pos: List[Node] = []
        kws: List[Tuple[str, Node]] = []
        if args_node is not None:
            for c in args_node.children:
                if not c.is_named or c.type in self.comment_types:
                    continue
                if c.type == "argument":
                    nm = c.child_by_field_name("name")
                    val = None
                    for x in c.children:
                        if x.is_named and (nm is None or x.id != nm.id):
                            val = x
                    if val is None:
                        continue
                    if nm is not None:
                        kws.append((ctx.text(nm, 60), val))
                    else:
                        pos.append(val)
                else:
                    pos.append(c)
        return callee, pos, kws

    def receiver(self, callee: Optional[Node]) -> Optional[Node]:
        if callee is None:
            return None
        p = callee.parent
        if p is not None and p.type in CALL_NAME_PARENTS:
            return p.child_by_field_name("object") or p.child_by_field_name("scope")
        if callee.type in self.member_types:
            return callee.child_by_field_name(self.member_types[callee.type][0])
        return None

    # ------------------------------------------------------------------ assignments
    def assignments(self, node: Node, ctx: FileCtx):
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None:
            return []
        op = "="
        if node.type == "augmented_assignment_expression":
            o = node.child_by_field_name("operator")
            op = ctx.text(o, 4) if o is not None else ".="
        return [(left, right, op)]

    def target_names(self, target: Node, ctx: FileCtx) -> List[str]:
        if target.type in ("list_literal", "array_creation_expression"):
            out = []
            for c in target.children:
                if c.type == "array_element_initializer":
                    kids = named_children(c)
                    if kids and kids[-1].type == "variable_name":
                        out.append(ctx.text(kids[-1], 100))
                elif c.type == "variable_name":
                    out.append(ctx.text(c, 100))
            return out
        d = self.dotted(target, ctx)
        return [d] if d else []

    def loop_binding(self, node: Node, ctx: FileCtx) -> Optional[Tuple[Node, Node]]:
        if node.type != "foreach_statement":
            return None
        kids = [c for c in node.children if c.is_named and c.type not in ("comment",)]
        if len(kids) < 2:
            return None
        it, tgt = kids[0], kids[1]
        if tgt.type == "pair":
            pk = named_children(tgt)
            tgt = pk[-1] if pk else tgt
        return tgt, it

    # ------------------------------------------------------------------ imports
    def imports(self, node: Node, ctx: FileCtx):
        q = first_named(node, ("qualified_name", "name", "namespace_name"))
        if q is None:
            return []
        mod = ctx.text(q, 300).lstrip("\\").replace("\\", ".")
        alias_node = node.child_by_field_name("alias")
        last = mod.split(".")[-1]
        alias = ctx.text(alias_node, 60) if alias_node is not None else None
        return [(ImportInfo(module=mod, alias=alias, line=ctx.line(node), kind="use"), {alias or last: mod})]

    # ------------------------------------------------------------------ misc
    def kv(self, node: Node, ctx: FileCtx):
        kids = named_children(node)
        if node.type == "array_element_initializer":
            if len(kids) < 2:
                return None
            k = kids[0]
            key = self.string_value(k, ctx)[0] if k.type in self.string_types else ctx.text(k, 100)
            return key.strip(), kids[-1]
        if node.type in ("property_element", "const_element"):
            if len(kids) < 2:
                return None
            return ctx.text(kids[0], 100).lstrip("$").strip(), kids[-1]
        return None

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            return op is not None and ctx.text(op, 2) == "."
        return node.type in ("encapsed_string", "heredoc")

    def visit_extra(self, node: Node, ex: Any) -> None:
        t = node.type
        if t == "program":
            ex.add_entry("top-level PHP code (runs on every request to this file)", node)
            return
        if t in INCLUDE_TYPES:
            arg = first_named(node)
            ex.add_synthetic_call(node, INCLUDE_TYPES[t], [arg] if arg is not None else [])
        elif t == "echo_statement":
            ex.add_synthetic_call(node, "echo", [c for c in node.children if c.is_named and c.type != "comment"])
        elif t == "print_intrinsic":
            ex.add_synthetic_call(node, "print", [c for c in node.children if c.is_named])
        elif t == "shell_command_expression":
            ex.add_synthetic_call(node, "shell_exec", [c for c in node.children if c.is_named] or [node])
        elif t == "exit_statement":
            kids = [c for c in node.children if c.is_named]
            if kids:
                ex.add_synthetic_call(node, "exit", kids)
        elif t == "cast_expression":
            ty = node.child_by_field_name("type")
            val = node.child_by_field_name("value")
            if ty is not None and val is not None and ctx_text(ex, ty).lower() in INT_CASTS:
                ex.add_synthetic_call(node, "int_cast", [val])
        elif t == "text_interpolation" or t == "text":
            return

    def entry_reason(self, fn: Any, ex: Any) -> str:
        return ""


def ctx_text(ex: Any, node: Node) -> str:
    return ex.ctx.text(node, 40).strip()
