"""Generic AST extractor.

One iterative pass over the tree collects: functions, classes, imports,
calls, member accesses, assignments, string literals, comments, key/value
settings and comparisons, plus control-flow counts. A second "resolve"
stage turns written names into candidate qualified names (import aliases,
variable origins, builder-chain roots, star imports) and matches them
against the language's rule pack.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .langs.base import FileCtx, LangSpec, Node, first_named, named_children
from .model import ClassInfo, FunctionInfo, ImportInfo, ParamInfo, ParseQuality, Tag
from .rules.base import ApiRule, CallView, KVRule, LanguageRules, MemberRule, normalize_name

QUALIFIED_LANGS = ("csharp", "rust", "cpp")
MAX_NODES = 1_500_000
MAX_CALLS = 200_000
RECOVER_SCAN = 64  # siblings inspected for the arguments of a call recovered from an ERROR node
MAX_MEMBERS = 300_000
MAX_STRINGS = 50_000
MAX_COMMENTS = 5_000


@dataclass
class Hit:
    rule: Any
    name: str
    desc: str
    category: str
    severity: str = "info"
    note: str = ""
    sink: Optional[str] = None
    source: Optional[str] = None
    flag: Optional[str] = None
    flag_title: str = ""
    confidence: float = 1.0
    sanitizer: bool = False


@dataclass
class CallSite:
    node: Node
    line: int
    raw: str
    callee: Optional[Node]
    args: List[Node]
    kwargs: List[Tuple[str, Node]]
    fn: FunctionInfo
    is_new: bool = False
    recovered: bool = False
    ptr_call: bool = False
    chain_root: Optional[str] = None
    root_args: List[Optional[str]] = field(default_factory=list)
    chain_args: List[Optional[str]] = field(default_factory=list)
    candidates: List[str] = field(default_factory=list)
    hits: List[Hit] = field(default_factory=list)
    local_target: Optional[FunctionInfo] = None

    @property
    def name(self) -> str:
        return self.raw or "<dynamic call>"

    @property
    def sanitizer(self) -> bool:
        return any(h.sanitizer for h in self.hits)


@dataclass
class MemberRef:
    node: Node
    dotted: str
    line: int
    fn: FunctionInfo
    write: bool = False
    hits: List[Hit] = field(default_factory=list)


@dataclass
class AssignRec:
    node: Node
    target: Node
    value: Optional[Node]
    op: str
    fn: FunctionInfo


@dataclass
class StringLit:
    value: str
    dynamic: bool
    line: int
    node: Node
    fn: FunctionInfo


def _norm_type(t: str) -> str:
    t = t.strip().lstrip(":").strip()
    for junk in ("*", "&", "mut ", "const ", "ref ", "out ", "in ", "readonly ", "?", "[]"):
        t = t.replace(junk, "")
    t = normalize_name(t)
    return t


class Extractor:
    def __init__(self, spec: LangSpec, rules: LanguageRules, ctx: FileCtx, max_nodes: int = MAX_NODES):
        self.spec = spec
        self.rules = rules
        self.ctx = ctx
        self.max_nodes = max_nodes
        self.module_fn = FunctionInfo(name="<module>", qualname="<module>", kind="module", line=1 + ctx.line_offset,
                                      end_line=1 + ctx.line_offset)
        self.functions: List[FunctionInfo] = []
        self.classes: List[ClassInfo] = []
        self.imports: List[ImportInfo] = []
        self.aliases: Dict[str, str] = {}
        self.star_modules: List[str] = []
        self.calls: List[CallSite] = []
        self.calls_by_id: Dict[int, CallSite] = {}
        self.members: List[MemberRef] = []
        self.members_by_id: Dict[int, MemberRef] = {}
        self.assigns: List[AssignRec] = []
        self.assigns_by_node: Dict[int, List[AssignRec]] = {}
        self.assign_target_ids: Set[int] = set()
        self.strings: List[StringLit] = []
        self.comments: List[Tuple[str, int]] = []
        self.kvs: List[Tuple[str, Node, int, FunctionInfo]] = []
        self._kv_seen: Set[Tuple[str, int]] = set()
        self.comparisons: List[Tuple[Node, str, Node, Node, FunctionInfo]] = []
        self.loop_bindings: Dict[int, Tuple[Node, Node]] = {}
        self.var_types: Dict[Tuple[str, str], str] = {}
        self._pending_origins: List[Tuple[str, str, Node]] = []
        self.var_origin: Dict[Tuple[str, str], str] = {}
        self.fn_by_node: Dict[int, FunctionInfo] = {}
        self.fn_by_qual: Dict[str, FunctionInfo] = {}
        self.entries: List[str] = []
        self.exported: Set[int] = set()
        self.unsafe_blocks: List[int] = []
        self.extra_tags: List[Tag] = []
        self.quality = ParseQuality()
        self.nodes_seen = 0
        self.truncated = False
        self.control_nodes: Set[int] = set()
        self.parents: Dict[int, Node] = {}
        self.root: Optional[Node] = None
        self.return_nodes: Dict[int, FunctionInfo] = {}

    # ------------------------------------------------------------------ hooks used by LangSpec.visit_extra
    def add_entry(self, text: str, node: Node) -> None:
        if text not in self.entries:
            self.entries.append(text)

    def mark_exported(self, node: Node) -> None:
        self.exported.add(node.id)

    def add_import(self, info: ImportInfo, aliases: Dict[str, str]) -> None:
        hint = self.rules.import_hint(info.module)
        if hint is not None and not info.note:
            info.note = hint.desc
        self.imports.append(info)
        for k, v in aliases.items():
            if k.startswith("*"):
                if v not in self.star_modules:
                    self.star_modules.append(v)
            else:
                self.aliases[k] = v

    def add_synthetic_call(self, node: Node, raw: str, args: List[Node]) -> None:
        """A call the grammar does not represent as a call node, such as the
        C++ constructor in ``std::ifstream in(path);``."""
        if node.id in self.calls_by_id or len(self.calls) >= MAX_CALLS:
            return
        fn = getattr(self, "_cur_fn", None) or self.module_fn
        cs = CallSite(node=node, line=self.ctx.line(node), raw=raw, callee=None, args=args, kwargs=[], fn=fn, is_new=True)
        self.calls.append(cs)
        self.calls_by_id[node.id] = cs

    def note_unsafe(self, node: Node) -> None:
        self.unsafe_blocks.append(self.ctx.line(node))

    def add_macro_tag(self, node: Node, category: str, desc: str) -> None:
        ln = self.ctx.line(node)
        self.extra_tags.append(Tag(rule_id=f"{self.spec.name}.macro", category=category, api=desc.split(" ", 1)[0],
                                   description=desc, line=ln, evidence=self.ctx.line_text(ln)))

    # ------------------------------------------------------------------ walk
    def run(self, root: Node) -> None:
        spec = self.spec
        stack: List[Tuple[Node, Optional[FunctionInfo], Optional[ClassInfo], Optional[Node]]] = [(root, None, None, None)]
        self.root = root
        self.module_fn.end_line = self.ctx.end_line(root)
        ftypes, ctypes = spec.function_types, spec.class_types
        parents = self.parents
        while stack:
            node, fn, cls, parent = stack.pop()
            if parent is not None:
                parents[node.id] = parent
            self.nodes_seen += 1
            if self.nodes_seen > self.max_nodes:
                self.truncated = True
                break
            t = node.type
            cur_fn = fn or self.module_fn
            child_fn, child_cls = fn, cls

            if t == "ERROR":
                self.quality.error_nodes += 1
                if len(self.quality.error_lines) < 50:
                    self.quality.error_lines.append(self.ctx.line(node))
                if parent is None or parent.type != "ERROR":
                    self._err_bytes = getattr(self, "_err_bytes", 0) + (node.end_byte - node.start_byte)
                self._recover_calls(node, cur_fn)
            elif node.is_missing:
                self.quality.missing_nodes += 1

            if not node.is_named:
                pass  # keyword tokens such as `function` / `class` share names with node types
            elif t in ftypes:
                f = self._make_function(node, fn, cls)
                child_fn, child_cls = f, None
            elif t in ctypes:
                c = self._make_class(node)
                child_cls = c

            if (t in spec.call_types or t in spec.new_types) and node.is_named:
                self._record_call(node, cur_fn)
            if t in spec.loop_types:
                cur_fn.loops += 1
                self.control_nodes.add(node.id)
                lb = spec.loop_binding(node, self.ctx)
                if lb is not None:
                    self.loop_bindings[node.id] = lb
            elif t in spec.branch_types:
                cur_fn.branches += 1
                self.control_nodes.add(node.id)
            if t in spec.try_types:
                cur_fn.try_blocks += 1
            if t in spec.return_types:
                cur_fn.returns += 1
                self.return_nodes[node.id] = cur_fn
            if t in spec.string_types:
                p = parent
                if (p is None or p.type not in spec.string_types) and len(self.strings) < MAX_STRINGS:
                    v, dyn = spec.string_value(node, self.ctx)
                    self.strings.append(StringLit(v, dyn, self.ctx.line(node), node, cur_fn))
            if t in spec.comment_types or t in ("line_comment", "block_comment"):
                if len(self.comments) < MAX_COMMENTS:
                    self.comments.append((self.ctx.text(node, 2000), self.ctx.line(node)))
            if t in spec.import_types:
                for info, al in spec.imports(node, self.ctx):
                    self.add_import(info, al)
            if t in spec.assignment_types:
                self._record_assign(node, cur_fn)
            dt = spec.declared_types(node, self.ctx) if t not in ("identifier",) else []
            for name, typ in dt:
                self.var_types[(cur_fn.qualname, name)] = _norm_type(typ)
            if t in spec.kv_types:
                kv = spec.kv(node, self.ctx)
                if kv is not None:
                    self._add_kv(kv[0], kv[1], cur_fn)
            if t in spec.binary_types:
                cmp_ = spec.comparison(node, self.ctx)
                if cmp_ is not None:
                    self.comparisons.append((cmp_[0], cmp_[1], cmp_[2], node, cur_fn))
            if (t in spec.member_types or t in spec.subscript_types) and len(self.members) < MAX_MEMBERS:
                if self._outermost_member(node, parent):
                    d = spec.dotted(node, self.ctx)
                    if d:
                        m = MemberRef(node=node, dotted=d, line=self.ctx.line(node), fn=cur_fn)
                        self.members.append(m)
                        self.members_by_id[node.id] = m
            self._cur_fn = cur_fn
            spec.visit_extra(node, self)

            ch = node.children
            if ch:
                for c in reversed(ch):
                    stack.append((c, child_fn, child_cls, node))

        total = max(1, len(self.ctx.src))
        self.quality.error_ratio = round(min(1.0, getattr(self, "_err_bytes", 0) / total), 3)
        self.quality.truncated = self.truncated
        for f in self.functions + [self.module_fn]:
            f.complexity = 1 + f.loops + f.branches
        self._resolve()

    # ------------------------------------------------------------------ records
    def _make_function(self, node: Node, parent: Optional[FunctionInfo], cls: Optional[ClassInfo]) -> FunctionInfo:
        spec, ctx = self.spec, self.ctx
        kind = spec.function_types[node.type]
        name = spec.func_name(node, ctx) or spec.anon_name(node, ctx)
        name = " ".join(name.split())[:120]
        parent_class = None
        if cls is not None and parent is None:
            parent_class = cls.name
            if kind == "function":
                kind = "method"
            if name in ("__init__", "constructor") or name == cls.name:
                kind = "constructor"
            cls.methods.append(name)
        if hasattr(spec, "receiver_type") and node.type == "method_declaration" and spec.name == "go":
            parent_class = spec.receiver_type(node, ctx) or None
        if parent is not None:
            qual = f"{parent.qualname}.{name}"
        elif parent_class:
            qual = f"{parent_class}.{name}"
        else:
            qual = name
        if qual in self.fn_by_qual:
            qual = f"{qual}@L{ctx.line(node)}"
        params = spec.func_params(node, ctx)
        decos = spec.func_decorators(node, ctx)
        f = FunctionInfo(name=name, qualname=qual, kind=kind, line=ctx.line(node), end_line=ctx.end_line(node),
                         params=params, parent_class=parent_class, decorators=[d[0] for d in decos],
                         is_async=spec.is_async(node, ctx), node=node, body=spec.func_body(node),
                         parent_qualname=parent.qualname if parent is not None else None)
        f._decorator_args = decos  # type: ignore[attr-defined]
        for p in params:
            if p.type:
                self.var_types[(qual, p.name)] = _norm_type(p.type)
        self.functions.append(f)
        self.fn_by_node[node.id] = f
        self.fn_by_qual[qual] = f
        return f

    def _make_class(self, node: Node) -> ClassInfo:
        spec, ctx = self.spec, self.ctx
        kind = spec.class_types[node.type]
        if hasattr(spec, "class_kind"):
            kind = spec.class_kind(node)
        c = ClassInfo(name=" ".join(spec.class_name(node, ctx).split())[:120], kind=kind, line=ctx.line(node),
                      end_line=ctx.end_line(node), bases=spec.class_bases(node, ctx),
                      decorators=[d[0] for d in spec.class_decorators(node, ctx)])
        c._decorator_args = spec.class_decorators(node, ctx)  # type: ignore[attr-defined]
        c._node = node  # type: ignore[attr-defined]
        self.classes.append(c)
        return c

    def _literal(self, node: Optional[Node]) -> Optional[str]:
        if node is None:
            return None
        spec = self.spec
        n = node
        hops = 0
        while n is not None and n.type in spec.wrapper_types and hops < 4:
            n = spec.unwrap_child(n)
            hops += 1
        if n is None:
            return None
        if n.type in spec.string_types:
            v, dyn = spec.string_value(n, self.ctx)
            return None if dyn else v
        if n.type in spec.literal_types or n.type in ("true", "false", "integer", "number", "boolean_literal"):
            return self.ctx.text(n, 60)
        if n.type in ("list", "array", "tuple", "expression_list", "array_creation_expression", "initializer_list"):
            first = first_named(n)
            return self._literal(first) if first is not None else None
        return None

    def _chain(self, callee: Optional[Node]) -> Tuple[Optional[str], List[Optional[str]], List[Optional[str]]]:
        """For a method call on a call chain (a.b(x).c(y).d()), find the
        innermost call (the chain root) and the literal args along the way."""
        spec = self.spec
        if callee is None or callee.type not in spec.member_types:
            return None, [], []
        obj = callee.child_by_field_name(spec.member_types[callee.type][0])
        root = None
        chain_args: List[Optional[str]] = []
        steps = 0
        while obj is not None and steps < 64:
            steps += 1
            if obj.type in spec.wrapper_types:
                obj = spec.unwrap_child(obj)
                continue
            if obj.type in spec.call_types or obj.type in spec.new_types:
                root = obj
                _, pos, _ = spec.call_parts(obj, self.ctx)
                chain_args = [self._literal(a) for a in pos[:8]] + chain_args
                f = obj.child_by_field_name(spec.call_function_field) if obj.type in spec.call_types else None
                if f is not None and f.type in spec.member_types:
                    obj = f.child_by_field_name(spec.member_types[f.type][0])
                    continue
                break
            if obj.type in spec.member_types:
                obj = obj.child_by_field_name(spec.member_types[obj.type][0])
                continue
            break
        if root is None:
            return None, [], []
        _, rpos, _ = spec.call_parts(root, self.ctx)
        root_args = [self._literal(a) for a in rpos[:8]]
        f = root.child_by_field_name(spec.call_function_field) if root.type in spec.call_types else \
            root.child_by_field_name(spec.new_types.get(root.type, ""))
        name = spec.dotted(f, self.ctx) if f is not None else None
        return name, root_args, chain_args

    def _is_ptr_call(self, callee: Optional[Node]) -> bool:
        n = callee
        hops = 0
        while n is not None and hops < 6:
            if n.type in ("cast_expression", "type_cast_expression"):
                return True
            if n.type in ("parenthesized_expression",):
                n = first_named(n)
                hops += 1
                continue
            return False
        return False

    def _record_call(self, node: Node, fn: FunctionInfo) -> None:
        if len(self.calls) >= MAX_CALLS:
            self.truncated = True
            return
        spec = self.spec
        callee, pos, kws = spec.call_parts(node, self.ctx)
        inner = callee
        hops = 0
        while inner is not None and inner.type in spec.wrapper_types and hops < 6:
            inner = spec.unwrap_child(inner)
            hops += 1
        if inner is not None and (inner.type in spec.call_types or inner.type in spec.new_types):
            raw = None  # f()() / (new X())(): calling a returned value, the inner call is recorded on its own
        else:
            raw = spec.dotted(callee, self.ctx) if callee is not None else None
        is_new = node.type in spec.new_types
        root, root_args, chain_args = self._chain(callee) if not is_new else (None, [], [])
        cs = CallSite(node=node, line=self.ctx.line(node), raw=raw or "", callee=callee, args=pos, kwargs=kws, fn=fn,
                      is_new=is_new, ptr_call=self._is_ptr_call(callee) and spec.name in ("c", "cpp"),
                      chain_root=root, root_args=root_args, chain_args=chain_args)
        self.calls.append(cs)
        self.calls_by_id[node.id] = cs

    def _recover_calls(self, err: Node, fn: FunctionInfo) -> None:
        """Inside an ERROR node, ``name (`` sequences are almost always calls
        whose closing paren is missing (truncated paste)."""
        spec = self.spec
        kids = err.children
        for i in range(len(kids) - 1):
            if len(self.calls) >= MAX_CALLS:
                self.truncated = True
                return
            a, b = kids[i], kids[i + 1]
            if b.type != "(" or b.is_named:
                continue
            if a.type == "ERROR" and a.named_child_count == 1 and a.child_count == 1:
                a = a.named_children[0]
            if a.type not in spec.identifier_types and a.type not in spec.member_types:
                continue
            raw = spec.dotted(a, self.ctx)
            if not raw or a.id in self.calls_by_id:
                continue
            args = []
            # Bounded look-ahead: an unclosed `f(f(f(...` would otherwise rescan the rest of
            # the ERROR node for every call (quadratic).
            for c in kids[i + 2:i + 2 + RECOVER_SCAN]:
                if c.type == ")":
                    break
                if c.is_named and c.type not in spec.comment_types:
                    args.append(c)
            cs = CallSite(node=a, line=self.ctx.line(a), raw=raw, callee=a, args=args, kwargs=[], fn=fn, recovered=True)
            self.calls.append(cs)
            self.calls_by_id[a.id] = cs
            self.quality.recovered_calls += 1

    def _record_assign(self, node: Node, fn: FunctionInfo) -> None:
        spec = self.spec
        for target, value, op in spec.assignments(node, self.ctx):
            if target is None:
                continue
            rec = AssignRec(node=node, target=target, value=value, op=op, fn=fn)
            self.assigns.append(rec)
            self.assigns_by_node.setdefault(node.id, []).append(rec)
            self.assign_target_ids.add(target.id)
            names = spec.target_names(target, self.ctx)
            if value is not None and len(names) == 1:
                self._pending_origins.append((fn.qualname, names[0], value))
            # x.verify = False style settings
            if value is not None and target.type in spec.member_types:
                d = spec.dotted(target, self.ctx)
                if d:
                    self._add_kv(d.split(".")[-1], value, fn)
            elif value is not None and target.type in spec.identifier_types:
                self._add_kv(self.ctx.text(target, 100), value, fn)

    def _add_kv(self, key: str, value: Node, fn: FunctionInfo) -> None:
        k = (key, value.id)
        if k in self._kv_seen:
            return
        self._kv_seen.add(k)
        self.kvs.append((key, value, self.ctx.line(value), fn))

    def parent(self, node: Node) -> Optional[Node]:
        """Parent lookup without tree-sitter's O(depth) ``Node.parent``."""
        p = self.parents.get(node.id)
        if p is not None or node.id in self.parents:
            return p
        return None if self.root is not None and node.id == self.root.id else node.parent

    def _outermost_member(self, node: Node, p: Optional[Node]) -> bool:
        if p is None:
            return True
        spec = self.spec
        if p.type in spec.member_types:
            of = p.child_by_field_name(spec.member_types[p.type][0])
            return of is None or of.id != node.id
        if p.type in spec.subscript_types:
            ofn = spec.subscript_types[p.type][0]
            of = p.child_by_field_name(ofn) if ofn else first_named(p)
            return of is None or of.id != node.id
        return True

    # ------------------------------------------------------------------ resolution
    def lookup_var(self, table: Dict[Tuple[str, str], str], fnq: str, name: str) -> Optional[str]:
        q: Optional[str] = fnq
        hops = 0
        while q is not None and hops < 16:
            hops += 1
            v = table.get((q, name))
            if v is not None:
                return v
            f = self.fn_by_qual.get(q)
            q = f.parent_qualname if f is not None else None
            if q is None and fnq != "<module>":
                break
        return table.get(("<module>", name))

    def _alias_resolve(self, raw: str) -> List[str]:
        if not raw:
            return []
        segs = raw.split(".")
        head, rest = segs[0], segs[1:]
        out = []
        if head in self.aliases:
            tgt = self.aliases[head]
            out.append(".".join([tgt] + rest) if rest else tgt)
        gk = "\x00go:" + head
        if gk in self.aliases:
            out.append(".".join([self.aliases[gk]] + rest) if rest else self.aliases[gk])
        return out

    def candidates_for(self, raw: str, fnq: str, chain_root: Optional[str] = None, bare_ok: bool = True) -> List[str]:
        if not raw:
            return []
        out: List[str] = []
        out += self._alias_resolve(raw)
        out.append(raw)
        segs = raw.split(".")
        if len(segs) > 1:
            head, rest = segs[0], ".".join(segs[1:])
            org = self.lookup_var(self.var_origin, fnq, head) or self.lookup_var(self.var_types, fnq, head)
            if org:
                for o in self._alias_resolve(org) + [org]:
                    out.append(f"{o}.{rest}")
        if chain_root:
            for r in self._alias_resolve(chain_root) + [chain_root]:
                out.append(f"{r}.{segs[-1]}")
        if len(segs) == 1 and bare_ok:
            for m in self.star_modules:
                out.append(f"{m}.{raw}")
        if len(segs) >= 3 and self.spec.name in QUALIFIED_LANGS:
            # fully qualified names: System.Diagnostics.Process.Start -> Process.Start
            for k in range(1, min(4, len(segs) - 1)):
                out.append(".".join(segs[k:]))
        seen = set()
        res = []
        for c in out:
            c = normalize_name(c)
            if c and c not in seen:
                seen.add(c)
                res.append(c)
        return res

    def _callview(self, cs: CallSite, name: str) -> CallView:
        lit = self._literal
        fnq = cs.fn.qualname
        types = []
        for a in cs.args[:12]:
            t = ""
            if a.type in self.spec.identifier_types:
                t = self.lookup_var(self.var_types, fnq, self.ctx.text(a, 100)) or ""
            types.append(t)
        rtype = ""
        rcv = self.spec.receiver(cs.callee)
        if rcv is not None and rcv.type in self.spec.identifier_types:
            rtype = self.lookup_var(self.var_types, fnq, self.ctx.text(rcv, 100)) or ""
        return CallView(
            name=name,
            args=[lit(a) for a in cs.args[:12]],
            arg_texts=[" ".join(self.ctx.text(a, 300).split()) for a in cs.args[:12]],
            kwargs={k: lit(v) for k, v in cs.kwargs[:24]},
            kw_texts={k: " ".join(self.ctx.text(v, 300).split()) for k, v in cs.kwargs[:24]},
            root_args=cs.root_args,
            chain_args=cs.chain_args,
            language=self.spec.name,
            arg_types=types,
            receiver_type=rtype,
        )

    def _apply(self, rule: Any, name: str, cv: Optional[CallView]) -> Optional[Hit]:
        ov: Dict[str, Any] = {}
        check = getattr(rule, "check", None)
        if check is not None and cv is not None:
            try:
                ov = check(cv) or {}
            except Exception:  # a buggy rule check must never crash analysis
                ov = {}
            if ov.get("skip"):
                return None
        return Hit(
            rule=rule, name=name, desc=ov.get("desc", rule.desc), category=ov.get("category", rule.category),
            severity=ov.get("severity", rule.severity), note=ov.get("note", rule.note),
            sink=ov["sink"] if "sink" in ov else rule.sink, source=getattr(rule, "source", None),
            flag=ov.get("flag", rule.flag), flag_title=ov.get("flag_title", rule.flag_title),
            confidence=float(ov.get("confidence", rule.confidence)), sanitizer=bool(getattr(rule, "sanitizer", False)),
        )

    @staticmethod
    def _argless_wildcard_sink(rule: Any, name: str, cs: CallSite) -> bool:
        """A sink rule matched only through a ``*.method`` wildcard, called with
        none of its sink arguments, is almost always a different API
        (``r.URL.Query()`` is not ``db.Query(sql)``)."""
        if not getattr(rule, "sink", None) or cs.recovered or cs.kwargs:
            return False
        sargs = getattr(rule, "sink_args", ()) or ()
        if not sargs or len(cs.args) > min(sargs):
            return False
        segs = name.split(".")
        for p in rule.compiled:
            if not p.lead and not p.trail and p.matches(segs):
                return False
        return True

    def _resolve(self) -> None:
        # 1) variable origins from assignments whose value is a call / constructor
        for fnq, name, value in self._pending_origins:
            v = value
            hops = 0
            while v is not None and v.type in self.spec.wrapper_types and hops < 6:
                v = self.spec.unwrap_child(v)
                hops += 1
            if v is None:
                continue
            cs = self.calls_by_id.get(v.id)
            if cs is None:
                continue
            base = cs.chain_root or cs.raw
            if base:
                res = self._alias_resolve(base)
                self.var_origin[(fnq, name)] = res[0] if res else base
        # 2) local function index
        by_name: Dict[str, List[FunctionInfo]] = {}
        for f in self.functions:
            if not f.name.startswith("<"):
                by_name.setdefault(f.name, []).append(f)
        api = self.rules.api_index
        for cs in self.calls:
            fnq = cs.fn.qualname
            cs.candidates = self.candidates_for(cs.raw, fnq, cs.chain_root)
            if cs.raw:
                segs = cs.raw.split(".")
                last = segs[-1]
                if last in by_name:
                    targets = by_name[last]
                    pick = None
                    if len(segs) == 1:
                        pick = next((t for t in targets if t.parent_class is None), None) or \
                            next((t for t in targets if t.parent_class == cs.fn.parent_class), None)
                    elif len(segs) == 2 and segs[0] in ("self", "this", "cls", "base", "super", "Self"):
                        pick = next((t for t in targets if t.parent_class == cs.fn.parent_class), None) or targets[0]
                    elif len(segs) == 2 and any(t.parent_class == segs[0] for t in targets):
                        pick = next(t for t in targets if t.parent_class == segs[0])
                    elif len(segs) == 2:
                        typ = self.lookup_var(self.var_types, fnq, segs[0]) or self.lookup_var(self.var_origin, fnq, segs[0])
                        if typ:
                            tname = typ.split(".")[-1]
                            pick = next((t for t in targets if t.parent_class == tname), None)
                    if pick is not None and len(segs) == 1 and segs[0] in self.aliases:
                        pick = None  # imported name shadows nothing local
                    cs.local_target = pick
            if cs.local_target is None:
                for rule, name in api.match(cs.candidates):
                    if self._argless_wildcard_sink(rule, name, cs):
                        continue
                    h = self._apply(rule, name, self._callview(cs, name))
                    if h is not None:
                        cs.hits.append(h)
        # 3) members
        midx = self.rules.member_index
        for m in self.members:
            m.write = m.node.id in self.assign_target_ids
            fnq = m.fn.qualname
            cands = self.candidates_for(m.dotted, fnq, bare_ok=False)
            if not m.write:
                extra = []
                for c in cands:
                    segs = c.split(".")
                    for k in range(len(segs) - 1, 0, -1):
                        extra.append(".".join(segs[:k]))
                cands = cands + extra
            for rule, name in midx.match(cands):
                if rule.mode == "read" and m.write:
                    continue
                if rule.mode == "write" and not m.write:
                    continue
                m.hits.append(Hit(rule=rule, name=name, desc=rule.desc, category=rule.category, severity=rule.severity,
                                  note=rule.note, sink=rule.sink if m.write else None,
                                  source=rule.source if not m.write else None, flag=rule.flag, flag_title=rule.flag_title,
                                  confidence=rule.confidence))
        # identifiers assigned directly (``location = url``) can match write rules too
        for a in self.assigns:
            if a.target.type in self.spec.identifier_types and a.target.id not in self.members_by_id:
                name = self.ctx.text(a.target, 100)
                hits = []
                for rule, nm in midx.match(self.candidates_for(name, a.fn.qualname, bare_ok=False)):
                    if rule.mode in ("write", "any"):
                        hits.append(Hit(rule=rule, name=nm, desc=rule.desc, category=rule.category, severity=rule.severity,
                                        note=rule.note, sink=rule.sink, flag=rule.flag, flag_title=rule.flag_title,
                                        confidence=rule.confidence))
                if hits:
                    m = MemberRef(node=a.target, dotted=name, line=self.ctx.line(a.target), fn=a.fn, write=True, hits=hits)
                    self.members.append(m)
                    self.members_by_id[a.target.id] = m
