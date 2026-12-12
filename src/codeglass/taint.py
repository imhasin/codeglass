"""Intra-file, name-based taint tracking.

Model
-----
* Each function body is evaluated in source order with an explicit
  post-order stack (never recursion), so every expression gets a set of
  *origins* and every statement updates a name -> origins environment.
* An origin is either a real source (``request.args``, ``argv``, a
  network read ...) or a pseudo origin "parameter i of this function".
  Pseudo origins reaching a sink, a return or another call build a
  per-function *summary* (param -> sink, param -> return), which call
  sites in other functions apply. Summaries are iterated to a small
  fixpoint (<= 3 rounds), so taint crosses local calls in either order.
* Sanitizer calls (``shlex.quote``, ``int``, ``html.escape`` ...) return
  clean values. Unknown calls conservatively pass their arguments and
  receiver through, but mark the flow as weaker.
* Assignments inside a branch or loop only add taint (weak update);
  straight-line assignments replace it. Loops are evaluated twice.

This is an explainer, not a verifier: it answers "can data from X plausibly
reach Y in this snippet", and the report says how confident it is.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from .extract import CallSite, Extractor
from .model import FlowStep, FunctionInfo, SOURCE_LABELS, TaintFlow

MAX_ORIGINS = 8
MAX_STEPS = 6
MAX_EVAL_NODES = 400_000
ROUNDS = 3
MAX_FLOWS = 2000

Steps = Tuple[Tuple[str, int], ...]


@dataclass(frozen=True)
class Origin:
    kind: str  # source kind, or "param"
    label: str
    line: int
    param: int = -1  # parameter index for pseudo origins
    weak: bool = False  # passed through an unknown call
    steps: Steps = ()

    @property
    def key(self) -> Tuple[str, str, int, int]:
        return (self.kind, self.label, self.line, self.param)

    @property
    def real(self) -> bool:
        return self.kind != "param"

    def step(self, label: str, line: int) -> "Origin":
        if len(self.steps) >= MAX_STEPS or (self.steps and self.steps[-1] == (label, line)):
            return self
        return Origin(self.kind, self.label, self.line, self.param, self.weak, self.steps + ((label, line),))

    def weaken(self) -> "Origin":
        if self.weak:
            return self
        return Origin(self.kind, self.label, self.line, self.param, True, self.steps)


Taint = FrozenSet[Origin]
EMPTY: Taint = frozenset()


def _cap(origins: Iterable[Origin]) -> Taint:
    best: Dict[Tuple[str, str, int, int], Origin] = {}
    for o in origins:
        k = o.key
        cur = best.get(k)
        # prefer strong over weak, then the shorter explanation
        if cur is None or (cur.weak and not o.weak) or (cur.weak == o.weak and len(o.steps) < len(cur.steps)):
            best[k] = o
        if len(best) >= MAX_ORIGINS * 4:
            break
    if len(best) <= MAX_ORIGINS:
        return frozenset(best.values())
    vals = sorted(best.values(), key=lambda o: (not o.real, o.weak, o.line))
    return frozenset(vals[:MAX_ORIGINS])


def _union(*sets: Iterable[Origin]) -> Taint:
    acc: List[Origin] = []
    for s in sets:
        acc.extend(s)
    if not acc:
        return EMPTY
    return _cap(acc)


@dataclass
class SinkUse:
    sink_kind: str
    sink: str
    rule_id: str
    line: int
    severity: str
    confidence: float
    via: Optional[str] = None
    path: Steps = ()


@dataclass
class Summary:
    param_sinks: Dict[int, List[SinkUse]] = field(default_factory=dict)
    returns_params: Set[int] = field(default_factory=set)
    returns_origins: Taint = EMPTY

    def signature(self) -> Tuple:
        return (
            tuple(sorted((i, tuple(sorted((u.rule_id, u.line) for u in us))) for i, us in self.param_sinks.items())),
            tuple(sorted(self.returns_params)),
            tuple(sorted(o.key for o in self.returns_origins)),
        )


# ---------------------------------------------------------------------- parameter sources
ROUTE_DECORATOR_TAILS = ("route", "get", "post", "put", "delete", "patch", "api_route", "websocket", "head", "options")
CS_HTTP_ATTRS = ("HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "Route", "AcceptVerbs")
CS_NOT_REQUEST_ATTRS = ("FromServices", "FromKeyedServices")


def mark_param_sources(ex: Extractor) -> None:
    """Set ``ParamInfo.source`` for parameters that carry untrusted data:
    typed request objects, framework route parameters, ``main(argc, argv)``,
    message-event callbacks and route-handler callbacks."""
    rules = ex.rules
    lang = ex.spec.name
    route_methods = set(rules.route_methods) | {"get", "post", "put", "delete", "patch", "all", "use", "head", "options"}
    for f in ex.functions:
        params = f.params
        if not params:
            continue
        for p in params:
            if p.source:
                continue
            if p.type:
                for ps in rules.param_sources:
                    if any(t in p.type for t in ps.type_contains):
                        p.source = ps.source
                        break
        name = f.name
        low = name.lower()
        # C / C++ / C# main(argc, argv) and main(string[] args)
        if name in ("main", "Main", "wmain", "_tmain", "WinMain") and f.parent_qualname is None:
            for p in params:
                if p.name in ("argv", "args", "envp", "lpCmdLine", "pCmdLine", "lpszCmdLine") and not p.source:
                    p.source = "argv"
        # AWS-style handlers
        if low in ("lambda_handler", "handler") and params and params[0].name in ("event", "req", "request") and not params[0].source:
            params[0].source = "http"
        # decorator-based routes (Flask / FastAPI / Django REST / Starlette)
        dargs = getattr(f, "_decorator_args", []) or []
        for dname, dnodes in dargs:
            tail = dname.split(".")[-1].split("(")[0]
            if lang == "python" and tail in ROUTE_DECORATOR_TAILS and "." in dname:
                path = ""
                if dnodes:
                    lit = ex._literal(dnodes[0])
                    path = lit or ""
                fastapi = tail != "route"
                for i, p in enumerate(params):
                    if p.source or p.name in ("self", "cls"):
                        continue
                    if f"<{p.name}>" in path or f":{p.name}>" in path or "{" + p.name + "}" in path or \
                            ("{" + p.name + ":") in path:
                        p.source = "http"
                    elif fastapi and not p.type.startswith(("Depends", "Session", "BackgroundTasks")):
                        p.source = "http"
            if lang == "csharp" and tail in CS_HTTP_ATTRS:
                for p in params:
                    if not p.source and not any(d in CS_NOT_REQUEST_ATTRS for d in p.decorators):
                        p.source = "http"
            if lang in ("javascript", "typescript", "tsx") and tail in ("Get", "Post", "Put", "Delete", "Patch", "All"):
                for p in params:
                    if not p.source and any(d.split("(")[0] in ("Query", "Body", "Param", "Headers", "Req", "Request")
                                            for d in p.decorators):
                        p.source = "http"
        # C# controller action without attributes
        if lang == "csharp" and f.parent_class and f.parent_class.endswith("Controller") and f.kind == "method" \
                and f.body is not None and not any(d.split(".")[-1] in ("DllImport", "LibraryImport", "NonAction")
                                                   for d in f.decorators):
            for p in params:
                if not p.source and p.type and not any(d in CS_NOT_REQUEST_ATTRS for d in p.decorators):
                    p.source = "http"
        # JS callbacks: app.get('/x', (req, res) => ...), addEventListener('message', e => ...)
        if name.startswith("<callback:") and f.node is not None:
            callee = name[len("<callback:"):-1]
            tail = callee.split(".")[-1]
            call = _enclosing_call(ex, f.node)
            first_lit = None
            if call is not None and call.args:
                first_lit = ex._literal(call.args[0])
            if tail in ("addEventListener", "on", "once") and first_lit == "message" and not params[0].source:
                params[0].source = "message"
            elif tail in route_methods and first_lit is not None and first_lit.startswith("/") and not params[0].source:
                params[0].source = "http"
        if name in ("onmessage", "window.onmessage", "self.onmessage") and not params[0].source:
            params[0].source = "message"


def _enclosing_call(ex: Extractor, fnode) -> Optional[CallSite]:
    p = ex.parent(fnode)
    hops = 0
    while p is not None and hops < 4:
        cs = ex.calls_by_id.get(p.id)
        if cs is not None:
            return cs
        p = ex.parent(p)
        hops += 1
    return None


# ---------------------------------------------------------------------- engine
class TaintEngine:
    def __init__(self, ex: Extractor):
        self.ex = ex
        self.spec = ex.spec
        self.ctx = ex.ctx
        self.summaries: Dict[str, Summary] = {}
        self.final_env: Dict[str, Dict[str, Taint]] = {}
        self.flows: Dict[Tuple, TaintFlow] = {}
        self.budget = MAX_EVAL_NODES
        self.exhausted = False
        spec = self.spec
        self._fn_types = set(spec.function_types)
        self._member_types = spec.member_types
        self._subscript_types = spec.subscript_types
        self._ident_types = set(spec.identifier_types)
        self._ident_types.discard("property_identifier")
        self._ident_types.discard("field_identifier")
        self._comparison_nodes = {c[3].id for c in ex.comparisons}
        self._iter_to_loop: Dict[int, Tuple[object, object]] = {}
        for _lid, (target, it) in ex.loop_bindings.items():
            if it is not None and target is not None:
                self._iter_to_loop[it.id] = (target, it)
        self._propagators = set(ex.rules.receiver_propagators)
        self._globals = dict(getattr(spec, "global_sources", {}) or {})
        self._globals.update(getattr(ex, "global_sources_extra", {}) or {})
        self._fn_nodes = {f.node.id: f for f in ex.functions if f.node is not None}
        self._cur: Optional[Tuple[FunctionInfo, Dict[str, Taint]]] = None

    # -------------------------------------------------------------- driver
    def run(self) -> List[TaintFlow]:
        ex = self.ex
        order = [ex.module_fn] + ex.functions
        for rnd in range(ROUNDS):
            before = {q: s.signature() for q, s in self.summaries.items()}
            for f in order:
                if self.budget <= 0:
                    self.exhausted = True
                    break
                self._analyse(f)
            after = {q: s.signature() for q, s in self.summaries.items()}
            if rnd > 0 and before == after:
                break
        return self._dedupe(sorted(self.flows.values(), key=lambda fl: (fl.sink_line, fl.source_line)))

    def _dedupe(self, flows: List[TaintFlow]) -> List[TaintFlow]:
        """When both ``req`` (a request-typed parameter) and ``req.query.x``
        reach the same sink, keep only the more specific source."""
        groups: Dict[Tuple, List[TaintFlow]] = {}
        for fl in flows:
            groups.setdefault((fl.sink_rule, fl.sink_line, fl.function, fl.source_kind), []).append(fl)
        drop: Set[int] = set()
        for grp in groups.values():
            if len(grp) < 2:
                continue
            labels = [g.source for g in grp]
            for g in grp:
                if any(other != g.source and (other.startswith(g.source + ".") or other.startswith(g.source + "["))
                       for other in labels):
                    drop.add(id(g))
        return [fl for fl in flows if id(fl) not in drop]

    def _analyse(self, f: FunctionInfo) -> None:
        body = f.body if f.node is not None else None
        root = body if body is not None else (f.node if f.node is not None else self._module_root())
        if root is None:
            return
        env: Dict[str, Taint] = {}
        for i, p in enumerate(f.params):
            init: List[Origin] = [Origin("param", p.name, f.line, param=i)]
            if p.source:
                init.append(Origin(p.source, p.name, f.line))
            env[p.name] = frozenset(init)
        summ = Summary()
        passes = 2 if f.loops else 1
        for _ in range(passes):
            self._eval_body(f, root, env, summ)
        self.summaries[f.qualname] = summ
        self.final_env[f.qualname] = env

    def _module_root(self):
        return self.ex.root

    # -------------------------------------------------------------- lookups
    def _lookup(self, f: FunctionInfo, env: Dict[str, Taint], name: str) -> Taint:
        if name in env:
            return env[name]
        q = f.parent_qualname if f.qualname != "<module>" else None
        hops = 0
        while q is not None and hops < 16:
            hops += 1
            penv = self.final_env.get(q)
            if penv is not None and name in penv:
                return frozenset(o for o in penv[name] if o.real)
            pf = self.ex.fn_by_qual.get(q)
            q = pf.parent_qualname if pf is not None else None
        if f.qualname != "<module>":
            menv = self.final_env.get("<module>")
            if menv is not None and name in menv:
                return frozenset(o for o in menv[name] if o.real)
        return EMPTY

    def _in_branch(self, node, stop) -> bool:
        parent = self.ex.parent
        p = parent(node)
        hops = 0
        ctrl = self.ex.control_nodes
        while p is not None and hops < 200:
            if stop is not None and p.id == stop.id:
                return False
            if p.id in ctrl:
                return True
            if p.type in self._fn_types:
                return False
            p = parent(p)
            hops += 1
        return False

    def _skip_ident(self, node) -> bool:
        """Identifiers that are names, not reads: keyword-arg names, object
        keys, member properties, declaration names."""
        p = self.ex.parent(node)
        if p is None:
            return False
        for fld in ("name", "key", "property", "field", "type", "label"):
            c = p.child_by_field_name(fld)
            if c is not None and c.id == node.id:
                # `x` in `let x = ...` is a name; `name` in a call isn't a field
                return p.type not in self.spec.call_types
        return False

    # -------------------------------------------------------------- evaluation
    def _eval_body(self, f: FunctionInfo, root, env: Dict[str, Taint], summ: Summary) -> None:
        spec, ex = self.spec, self.ex
        self._cur = (f, env)
        self._D: Dict[int, str] = {}
        T: Dict[int, Taint] = {}
        stack: List[Tuple[object, bool]] = [(root, False)]
        root_is_fn = root.type in self._fn_types
        while stack:
            node, done = stack.pop()
            if not done:
                self.budget -= 1
                if self.budget <= 0:
                    self.exhausted = True
                    return
                t = node.type
                if t in self._fn_types and not (root_is_fn and node.id == root.id):
                    T[node.id] = EMPTY  # nested function: analysed on its own
                    continue
                stack.append((node, True))
                kids = node.children
                if t in self._member_types:
                    obj = node.child_by_field_name(self._member_types[t][0])
                    kids = [obj] if obj is not None else []
                for c in reversed(kids):
                    if c.is_named:
                        stack.append((c, False))
                continue
            T[node.id] = self._post(f, node, env, summ, T, root)

    def _cheap_dotted(self, node, t: str, T: Dict[int, Taint]) -> Optional[str]:
        """Dotted name built from the already-visited object child (O(1) per
        node, unlike re-walking the chain); None past 300 characters."""
        if t not in self._member_types:
            return None
        of, pf = self._member_types[t]
        obj = node.child_by_field_name(of)
        prop = node.child_by_field_name(pf)
        if obj is None or prop is None:
            return None
        od = self._D.get(obj.id)
        if od is None or len(od) > 300:
            return None
        d = od + "." + self.ctx.text(prop, 100)
        self._D[node.id] = d
        return d

    def _children_taint(self, node, T: Dict[int, Taint]) -> Taint:
        acc: List[Origin] = []
        for c in node.children:
            if c.is_named:
                v = T.get(c.id)
                if v:
                    acc.extend(v)
        return _cap(acc) if acc else EMPTY

    def _post(self, f: FunctionInfo, node, env: Dict[str, Taint], summ: Summary, T: Dict[int, Taint], root) -> Taint:
        ex, spec, ctx = self.ex, self.spec, self.ctx
        t = node.type
        nid = node.id
        res: Taint = EMPTY

        if t in self._ident_types:
            name = ctx.text(node, 100)
            self._D[nid] = name
            if not self._skip_ident(node):
                res = self._lookup(f, env, name)
                if not res and name in self._globals and name not in env:
                    res = frozenset([Origin(self._globals[name], name, ctx.line(node))])
        elif t in self._member_types or t in self._subscript_types:
            m = ex.members_by_id.get(nid)
            acc: List[Origin] = []
            d = m.dotted if m is not None else self._cheap_dotted(node, t, T)
            if d and d in env:
                acc.extend(env[d])
            if m is not None and not m.write:
                for h in m.hits:
                    if h.source:
                        acc.append(Origin(h.source, m.dotted, m.line))
            if t in self._member_types:
                obj = node.child_by_field_name(self._member_types[t][0])
                if obj is not None:
                    acc.extend(T.get(obj.id, EMPTY))
            else:
                ofn = self._subscript_types[t][0]
                obj = node.child_by_field_name(ofn) if ofn else None
                if obj is None:
                    for c in node.children:
                        if c.is_named:
                            obj = c
                            break
                if obj is not None:
                    acc.extend(T.get(obj.id, EMPTY))
            res = _cap(acc) if acc else EMPTY
        elif nid in self._comparison_nodes:
            res = EMPTY
        elif nid in ex.calls_by_id:
            res = self._call(f, ex.calls_by_id[nid], env, summ, T)
        else:
            res = self._children_taint(node, T)

        # statements / effects
        recs = ex.assigns_by_node.get(nid)
        if recs:
            for rec in recs:
                self._assign(f, rec, env, summ, T, root)
        lp = self._iter_to_loop.get(nid)
        if lp is not None:
            target, _it = lp
            val = res
            if val:
                ln = ctx.line(target)
                for name in spec.target_names(target, ctx)[:16]:
                    env[name] = _union(env.get(name, EMPTY), (o.step(f"for {name} in …", ln) for o in val))
        if nid in ex.return_nodes and ex.return_nodes[nid] is f:
            val = self._children_taint(node, T)
            if val:
                summ.returns_params |= {o.param for o in val if not o.real}
                summ.returns_origins = _union(summ.returns_origins, (o for o in val if o.real))
        # expression-bodied arrow functions / lambdas return their body
        if root is not None and nid == root.id and f.body is not None and root.type not in ("block", "statement_block",
                                                                                        "compound_statement",
                                                                                        "block_expression",
                                                                                        "constructor_body") \
                and res:
            summ.returns_params |= {o.param for o in res if not o.real}
            summ.returns_origins = _union(summ.returns_origins, (o for o in res if o.real))
        return res

    # -------------------------------------------------------------- calls
    def _val(self, node, T: Dict[int, Taint], f: Optional[FunctionInfo] = None, env: Optional[Dict[str, Taint]] = None
             ) -> Taint:
        v = T.get(node.id)
        if v is not None:
            return v
        # C++ "most vexing parse" constructor arguments arrive as type_identifier nodes
        if node.type == "type_identifier" and self._cur is not None:
            f2, env2 = self._cur
            return self._lookup(f2, env2, self.ctx.text(node, 100))
        return EMPTY

    def _arg_taint(self, cs: CallSite, T: Dict[int, Taint], idx: Optional[Iterable[int]], kw: Optional[Iterable[str]]
                   ) -> Taint:
        acc: List[Origin] = []
        if idx is None:
            for a in cs.args:
                acc.extend(self._val(a, T))
            for _k, v in cs.kwargs:
                acc.extend(T.get(v.id, EMPTY))
        else:
            for i in idx:
                if 0 <= i < len(cs.args):
                    acc.extend(self._val(cs.args[i], T))
            if kw:
                kws = set(kw)
                for k, v in cs.kwargs:
                    if k in kws:
                        acc.extend(T.get(v.id, EMPTY))
        return _cap(acc) if acc else EMPTY

    def _receiver_taint(self, cs: CallSite, T: Dict[int, Taint]) -> Taint:
        rcv = self.spec.receiver(cs.callee)
        if rcv is None:
            return EMPTY
        return T.get(rcv.id, EMPTY)

    def _call(self, f: FunctionInfo, cs: CallSite, env: Dict[str, Taint], summ: Summary, T: Dict[int, Taint]) -> Taint:
        ex = self.ex
        all_args = self._arg_taint(cs, T, None, None)
        rcv = self._receiver_taint(cs, T)
        if cs.callee is not None:
            ct = T.get(cs.callee.id, EMPTY)  # request.args.get(...): the callee member itself is a source
            if ct:
                rcv = _union(rcv, ct)
        # sinks
        for h in cs.hits:
            if not h.sink:
                continue
            r = h.rule
            sargs = getattr(r, "sink_args", None)
            skw = getattr(r, "sink_kwargs", None)
            val = self._arg_taint(cs, T, sargs, skw) if (sargs is not None or skw) else all_args
            if cs.chain_root and not val:
                # builder chains: Command::new(x).arg(y).output()
                val = EMPTY
            if val:
                self._reach(f, summ, val, SinkUse(h.sink, cs.name, r.id, cs.line, h.severity, h.confidence))
        # out-args (C recv(fd, buf, ...), Go fmt.Scan(&x)) and copy-style propagation
        for h in cs.hits:
            outs = getattr(h.rule, "out_args", None)
            if not outs:
                continue
            fill: Taint
            if h.source:
                fill = frozenset([Origin(h.source, cs.name, cs.line)])
            else:
                others = [i for i in range(len(cs.args)) if i not in outs]
                fill = self._arg_taint(cs, T, others, None)
            if not fill:
                continue
            for i in outs:
                if 0 <= i < len(cs.args):
                    for name in self._names_of(cs.args[i]):
                        env[name] = _union(env.get(name, EMPTY), (o.step(f"{name} filled by {cs.name}()", cs.line)
                                                                 for o in fill))
        # receiver propagators: list.append(x), sb.Append(x), s.push_str(x)
        if cs.raw and "." in cs.raw and all_args:
            tail = cs.raw.split(".")[-1]
            if tail in self._propagators or tail.lower() in self._propagators:
                rnode = self.spec.receiver(cs.callee)
                if rnode is not None:
                    for name in self._names_of(rnode):
                        env[name] = _union(env.get(name, EMPTY), (o.step(f"{name}.{tail}(…)", cs.line) for o in all_args))
        # local function summaries
        tgt = cs.local_target
        if tgt is not None:
            s = self.summaries.get(tgt.qualname)
            offset = 0
            if tgt.params and tgt.params[0].name in ("self", "cls") and "." in (cs.raw or ""):
                offset = 1
            ret: List[Origin] = []
            if s is not None:
                for pi, uses in s.param_sinks.items():
                    ai = pi - offset
                    if ai < 0 or ai >= len(cs.args):
                        continue
                    val = T.get(cs.args[ai].id, EMPTY)
                    if not val:
                        continue
                    for u in uses:
                        val2 = frozenset(o.step(f"passed to {tgt.name}()", cs.line) for o in val)
                        self._reach(f, summ, val2, SinkUse(u.sink_kind, u.sink, u.rule_id, u.line, u.severity, u.confidence,
                                                           via=u.via or tgt.qualname, path=u.path))
                for pi in s.returns_params:
                    ai = pi - offset
                    if 0 <= ai < len(cs.args):
                        ret.extend(o.step(f"returned by {tgt.name}()", cs.line) for o in T.get(cs.args[ai].id, EMPTY))
                ret.extend(o.step(f"returned by {tgt.name}()", cs.line) for o in s.returns_origins)
            return _cap(ret) if ret else EMPTY
        # return value
        if any(h.sanitizer for h in cs.hits):
            return EMPTY
        srcs = [Origin(h.source, cs.name, cs.line) for h in cs.hits if h.source]
        if srcs:
            return _cap(srcs + list(rcv))
        if not all_args and not rcv:
            return EMPTY
        if cs.hits and not any(h.sink for h in cs.hits):
            return _union(all_args, rcv)  # a recognised API (string builders, encoders): keep strength
        # unknown call (or the result of a sink call): its arguments may or may not flow into the
        # result, so they are weakened; methods on a tainted receiver (getters) keep strength
        return _union((o.weaken() for o in all_args), rcv)

    def _names_of(self, node) -> List[str]:
        """Variable names an argument expression refers to (``buf``, ``&x``, ``this.buf``)."""
        spec, ctx = self.spec, self.ctx
        n = node
        hops = 0
        while n is not None and hops < 4 and n.type not in self._ident_types and n.type not in self._member_types:
            nn = None
            for c in n.children:
                if c.is_named:
                    nn = c
                    break
            n = nn
            hops += 1
        if n is None:
            return []
        if n.type in self._ident_types:
            return [ctx.text(n, 100)]
        d = spec.dotted(n, ctx)
        return [d] if d else []

    # -------------------------------------------------------------- assignments
    def _assign(self, f: FunctionInfo, rec, env: Dict[str, Taint], summ: Summary, T: Dict[int, Taint], root) -> None:
        spec, ctx, ex = self.spec, self.ctx, self.ex
        val = T.get(rec.value.id, EMPTY) if rec.value is not None else EMPTY
        ln = ctx.line(rec.target)
        # member write sinks: el.innerHTML = x, psi.FileName = x, cmd.CommandText = x
        m = ex.members_by_id.get(rec.target.id)
        if m is not None and any(h.sink for h in m.hits):
            for h in m.hits:
                if h.sink and val:
                    self._reach(f, summ, val, SinkUse(h.sink, m.dotted, h.rule.id, m.line, h.severity, h.confidence))
            return  # writing a sink property (innerHTML, location) does not make later reads of it tainted
        names = spec.target_names(rec.target, ctx)[:32]
        if not names:
            return
        weak = rec.op not in ("=", ":=") or self._in_branch(rec.node, root)
        multi = len(names) > 1
        for name in names:
            if val:
                label = f"{name} = …" if not multi else f"{name} destructured"
                new = frozenset(o.step(label, ln) for o in val)
            else:
                new = EMPTY
            if weak:
                if new:
                    env[name] = _union(env.get(name, EMPTY), new)
            else:
                env[name] = new
                # writing a whole object resets its tracked members (obj.x)
                if "." not in name:
                    pre = name + "."
                    for k in [k for k in env if k.startswith(pre)]:
                        del env[k]

    # -------------------------------------------------------------- reaching a sink
    def _reach(self, f: FunctionInfo, summ: Summary, val: Taint, use: SinkUse) -> None:
        for o in val:
            if not o.real:
                lst = summ.param_sinks.setdefault(o.param, [])
                if not any(u.rule_id == use.rule_id and u.line == use.line for u in lst) and len(lst) < 32:
                    lst.append(SinkUse(use.sink_kind, use.sink, use.rule_id, use.line, use.severity, use.confidence,
                                       via=use.via, path=o.steps + use.path))
                continue
            key = (o.kind, o.label, o.line, use.rule_id, use.line)
            if key in self.flows:
                continue
            if len(self.flows) >= MAX_FLOWS:
                self.exhausted = True
                return
            path = [FlowStep(f"{SOURCE_LABELS.get(o.kind, o.kind)}: {o.label}", o.line)]
            path += [FlowStep(lbl, ln) for lbl, ln in o.steps]
            path += [FlowStep(lbl, ln) for lbl, ln in use.path]
            path.append(FlowStep(f"sink: {use.sink}", use.line))
            conf = use.confidence * (0.7 if o.weak else 0.9)
            if use.via:
                conf *= 0.9
            self.flows[key] = TaintFlow(
                source_kind=o.kind, source=o.label, source_line=o.line, sink_kind=use.sink_kind, sink=use.sink,
                sink_rule=use.rule_id, sink_line=use.line, function=f.qualname, path=path[:12],
                confidence=round(max(0.05, min(1.0, conf)), 2), via_call=use.via,
            )

    # -------------------------------------------------------------- reporting helpers
    def param_sink_report(self) -> List[Tuple[FunctionInfo, str, SinkUse]]:
        """Parameters that reach a sink, per function (for 'dangerous helper'
        explanations of library-style code with no visible source)."""
        out = []
        for f in self.ex.functions:
            s = self.summaries.get(f.qualname)
            if s is None:
                continue
            for pi, uses in s.param_sinks.items():
                if 0 <= pi < len(f.params):
                    for u in uses:
                        out.append((f, f.params[pi].name, u))
        return out


def run_taint(ex: Extractor) -> Tuple[List[TaintFlow], TaintEngine]:
    mark_param_sources(ex)
    eng = TaintEngine(ex)
    flows = eng.run()
    return flows, eng
