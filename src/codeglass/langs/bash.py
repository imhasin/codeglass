"""Bash / POSIX shell grammar hooks (tree-sitter-bash).

Shell scripts matter in CTFs mostly as the thing a privileged user runs: a
root cron job, a sudo-allowed helper, a backup script. Every ``command`` is a
call whose callee is its ``command_name``; ``$1``..``$9``/``$@`` are
command-line arguments and variables filled by ``read`` are user input.
"""

from __future__ import annotations

from typing import Any, List, Optional, Tuple

from ..model import ImportInfo, ParamInfo
from .base import FileCtx, LangSpec, Node, first_named, named_children

READ_FLAGS_WITH_VALUE = {"-p", "-t", "-n", "-N", "-d", "-u", "-a", "-i"}
POSITIONAL = {str(i): "argv" for i in range(1, 10)}
POSITIONAL.update({"@": "argv", "*": "argv", "#": "argv"})


class BashSpec(LangSpec):
    name = "bash"
    display = "Shell (bash/sh)"

    function_types = {"function_definition": "function"}
    class_types: dict = {}
    call_types = {"command"}
    call_function_field = "name"
    call_args_field = ""
    new_types: dict = {}
    loop_types = {"for_statement", "c_style_for_statement", "while_statement"}
    branch_types = {"if_statement", "elif_clause", "case_item"}
    try_types: set = set()
    return_types: set = set()
    string_types = {"string", "raw_string", "ansi_c_string", "heredoc_body"}
    string_content_types = {"string_content"}
    string_escape_types: set = set()
    string_interp_types = {"simple_expansion", "expansion", "command_substitution", "arithmetic_expansion"}
    comment_types = {"comment"}
    identifier_types = {"variable_name", "special_variable_name"}
    self_types: set = set()
    member_types: dict = {}
    subscript_types: dict = {}
    wrapper_types = {"command_name"}
    assignment_types = {"variable_assignment"}
    import_types: set = set()
    kv_types: set = set()
    binary_types = {"binary_expression"}
    eq_ops = {"==", "=", "!=", "=~", "-eq", "-ne"}
    literal_types = {"number", "word"}
    global_sources = dict(POSITIONAL)

    def dotted(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        if node is None:
            return None
        n = node
        if n.type == "command":
            n = n.child_by_field_name("name")
            if n is None:
                return None
        if n.type == "command_name":
            inner = first_named(n)
            if inner is None or inner.type not in ("word",):
                return None  # $cmd / "$(...)" as the program: dynamic
            n = inner
        if n.type in ("variable_name", "special_variable_name"):
            return ctx.text(n, 100)
        if n.type == "word":
            txt = ctx.text(n, 200).strip()
            if not txt:
                return None
            base = txt.rsplit("/", 1)[-1]
            return base.replace(".", "_") or None
        return None

    def string_value(self, node: Node, ctx: FileCtx, depth: int = 0) -> Tuple[str, bool]:
        t = node.type
        if t == "raw_string":
            return ctx.text(node, 400000)[1:-1], False
        if t == "ansi_c_string":
            from .base import decode_escapes_in
            return decode_escapes_in(ctx.text(node, 400000)[2:-1]), False
        parts: List[str] = []
        dynamic = False
        for c in node.children:
            if c.type == "string_content":
                parts.append(ctx.text(c, 400000))
            elif c.is_named:
                dynamic = True
                parts.append("{…}")
        if not parts and not dynamic:
            return self.strip_quotes(ctx.text(node, 400000)), False
        return "".join(parts), dynamic

    def func_name(self, node: Node, ctx: FileCtx) -> str:
        n = node.child_by_field_name("name")
        return ctx.text(n, 100) if n is not None else ""

    def func_params(self, node: Node, ctx: FileCtx) -> List[ParamInfo]:
        return []

    def call_parts(self, node: Node, ctx: FileCtx):
        callee = node.child_by_field_name("name")
        pos = [c for c in node.children_by_field_name("argument")]
        return callee, pos, []

    def receiver(self, callee: Optional[Node]) -> Optional[Node]:
        return None

    def assignments(self, node: Node, ctx: FileCtx):
        left = node.child_by_field_name("name")
        right = node.child_by_field_name("value")
        if left is None:
            return []
        op = "+=" if any(not c.is_named and c.type == "+=" for c in node.children) else "="
        return [(left, right, op)]

    def target_names(self, target: Node, ctx: FileCtx) -> List[str]:
        if target.type in ("variable_name", "special_variable_name"):
            return [ctx.text(target, 100)]
        if target.type == "subscript":
            n = target.child_by_field_name("name")
            return [ctx.text(n, 100)] if n is not None else []
        return []

    def loop_binding(self, node: Node, ctx: FileCtx) -> Optional[Tuple[Node, Node]]:
        if node.type != "for_statement":
            return None
        var = node.child_by_field_name("variable")
        vals = node.children_by_field_name("value")
        if var is None or not vals:
            return None
        return var, vals[0]

    def literal_index(self, node: Optional[Node], ctx: FileCtx) -> Optional[str]:
        return None

    def comparison(self, node: Node, ctx: FileCtx):
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        op = node.child_by_field_name("operator")
        if left is None or right is None or op is None:
            return None
        ops = ctx.text(op, 4)
        if ops in self.eq_ops:
            return left, ops, right
        return None

    def is_concat(self, node: Node, ctx: FileCtx) -> bool:
        return node.type in ("concatenation", "string")

    def visit_extra(self, node: Node, ex: Any) -> None:
        if node.type == "program":
            ex.add_entry("top-level script commands (run top to bottom)", node)
            return
        if node.type != "command":
            return
        name = node.child_by_field_name("name")
        if name is None:
            return
        word = first_named(name)
        if word is None or word.type != "word" or ex.ctx.text(word, 20).strip() not in ("read", "mapfile", "readarray"):
            return
        # variables filled by `read` hold whatever the user typed
        extra = ex.__dict__.setdefault("global_sources_extra", {})
        skip = False
        for arg in node.children_by_field_name("argument"):
            txt = ex.ctx.text(arg, 100)
            if skip:
                skip = False
                continue
            if arg.type == "word" and txt.startswith("-"):
                if txt in READ_FLAGS_WITH_VALUE or (len(txt) > 2 and txt[-1] in "ptnNdua" and txt[1:].isalpha()):
                    skip = True
                continue
            if arg.type == "word" and txt.replace("_", "").isalnum():
                extra[txt] = "stdin"
        if not any(v == "stdin" for v in extra.values()):
            extra["REPLY"] = "stdin"

    def imports(self, node: Node, ctx: FileCtx):
        return []
