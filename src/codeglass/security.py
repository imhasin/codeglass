"""Security flags, kept separate from the plain explanation.

Every finding carries a remediation note (how the code should be fixed or
what makes it safe). Findings describe the weakness; they never include
attack payloads.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .extract import Extractor
from .model import (SEV_RANK, SEVERITIES, SINK_LABELS, SOURCE_LABELS, Finding, FunctionInfo, TaintFlow)
from .rules.base import KVRule
from .secrets import SecretHit
from .textsafe import BIDI_CHARS, clean, mask, short

REMEDIATION: Dict[str, str] = {
    "command": "Avoid the shell: pass an argument list to the process API (no shell=True / sh -c), validate input against an "
               "allow-list, and never build command strings from untrusted data.",
    "code": "Do not evaluate dynamic code. Replace eval/Function/exec with explicit parsing (JSON.parse, ast.literal_eval) "
            "or a lookup table of allowed operations.",
    "sql": "Use parameterised queries / prepared statements with bound values; never concatenate or format untrusted "
           "data into SQL text.",
    "nosql": "Validate query shape and types (reject objects/operators where a scalar is expected) and use the driver's "
             "typed query builders.",
    "path": "Resolve the path and verify it stays under an allowed base directory; reject '..', absolute paths and "
            "symlinks; prefer IDs mapped to server-side paths.",
    "file-write": "Write only to fixed, server-chosen locations; validate the content type and size.",
    "deserialize": "Never deserialize untrusted data with object-instantiating formats (pickle, BinaryFormatter, "
                   "node-serialize, unsafe YAML). Use a data-only format such as JSON with a schema.",
    "ssrf": "Validate outbound URLs against an allow-list of schemes and hosts, resolve and block internal/link-local "
            "addresses, and disable redirects to untrusted locations.",
    "xss": "Encode output for its context (HTML-escape, textContent instead of innerHTML, auto-escaping templates) and "
           "sanitise any HTML that must be rendered with a vetted sanitizer.",
    "redirect": "Only redirect to relative paths or an allow-list of destinations; reject user-supplied absolute URLs "
                "and javascript: schemes.",
    "format": "Always use a constant format string (printf(\"%s\", s)); never pass user data as the format argument.",
    "memory": "Use bounded copies with explicit destination sizes (snprintf, strlcpy, memcpy with checked lengths) and "
              "validate lengths read from input.",
    "ldap": "Escape LDAP filter metacharacters (RFC 4515) or use a parameterised filter API.",
    "xpath": "Use parameterised XPath (variables) or strictly validate input before building expressions.",
    "template": "Never build template source from user input; pass user data only as template context variables.",
    "header": "Strip CR/LF from header values and validate them against expected formats.",
    "xml": "Disable DTDs and external entity resolution in the XML parser (or use defusedxml / secure parser settings).",
    "regex": "Do not compile user-controlled regular expressions; if unavoidable, use a linear-time engine or timeouts.",
    "log": "Neutralise CR/LF and control characters in logged user input.",
    "reflection": "Restrict dynamically loaded types/modules to an explicit allow-list.",
    "email": "Strip CR/LF from header fields and validate addresses.",
}
GENERIC_FLAG_REMEDIATION: Dict[str, str] = {
    "crypto": "Use modern primitives: SHA-256+/bcrypt/argon2 for passwords, AES-GCM or ChaCha20-Poly1305 for encryption, "
              "and keep certificate/host verification enabled.",
    "deserialize": REMEDIATION["deserialize"],
    "random": "Use a cryptographically secure RNG (secrets, crypto.randomBytes, RandomNumberGenerator, crypto/rand) for "
              "tokens, keys and anything security-relevant.",
    "network": "Keep TLS certificate and hostname verification enabled.",
    "http-client": "Keep TLS certificate and hostname verification enabled.",
    "auth": "Verify signatures, expiry and audience on every token; never accept the 'none' algorithm.",
    "memory": REMEDIATION["memory"],
    "fs-write": "Create temporary files with mkstemp/O_EXCL in private directories and check permissions.",
    "xml": REMEDIATION["xml"],
    "http-server": "Disable debug modes and verbose errors outside development.",
    "template": "Keep template auto-escaping enabled.",
    "messaging": "Always specify an exact target origin for postMessage and check event.origin in message handlers.",
    "storage": "Set HttpOnly, Secure and SameSite on session cookies; keep secrets out of browser storage.",
    "dom-sink": REMEDIATION["xss"],
    "process": "Avoid passing untrusted data to process-control APIs.",
}

REMOTE_SOURCES = {"http", "network", "message", "dom", "storage"}
LOCAL_SOURCES = {"user", "stdin", "file", "db"}
OPERATOR_SOURCES = {"argv", "env"}

CRED_WORDS = ("pass", "pwd", "secret", "token", "apikey", "api_key", "auth", "user", "login", "admin", "role", "pin", "otp",
              "code", "flag", "answer", "key", "license", "serial", "username", "email", "session", "cookie")
SERVER_CRED_WORDS = ("pass", "pwd", "secret", "token", "apikey", "api_key", "pin", "otp", "flag", "answer", "license",
                     "serial", "key", "auth")
SHORT_CRED_TOKENS = {"pw", "pwd", "pin", "pass", "otp", "pc", "secret", "input", "guess", "answer", "code", "buf", "buffer",
                     "line", "attempt", "entered", "given", "serial", "license"}
_DOTTED = re.compile(r"[a-z_$][a-z0-9_$]{0,60}(?:(?:\.|->|::)[a-z_$][a-z0-9_$]{0,60}){1,10}")
DANGEROUS_SINKS_FOR_DYNAMIC = {"command", "code", "sql", "nosql", "deserialize", "template", "format", "ldap", "xpath", "xml"}


def _down(sev: str, steps: int) -> str:
    r = max(1, SEV_RANK.get(sev, 0) - steps)  # never below "low"
    for s in SEVERITIES:
        if SEV_RANK[s] == r:
            return s
    return "low"


def scale_severity(sink_sev: str, source_kind: str) -> str:
    base = sink_sev if sink_sev in SEV_RANK and sink_sev != "info" else "medium"
    if source_kind in REMOTE_SOURCES:
        return base
    if source_kind in LOCAL_SOURCES:
        return _down(base, 1)
    if source_kind in OPERATOR_SOURCES:
        return _down(base, 2)
    return _down(base, 2)


def _ev(ex: Extractor, line: int) -> str:
    return ex.ctx.line_text(line, 200)


class SecurityAnalyzer:
    def __init__(self, ex: Extractor, flows: List[TaintFlow], engine: Any, reveal: bool = False, path: str = ""):
        self.ex = ex
        self.flows = flows
        self.engine = engine
        self.reveal = reveal
        self.path = path
        self.findings: List[Finding] = []
        self._keys: Set[Tuple] = set()
        self.sensitive: List[str] = []  # literals that must be masked elsewhere in the report
        self._sev_index: Optional[Dict[Tuple[str, int], str]] = None

    def add(self, f: Finding, key: Optional[Tuple] = None) -> None:
        k = key or (f.finding_type, f.line, f.title)
        if k in self._keys:
            return
        self._keys.add(k)
        f.file = self.path
        self.findings.append(f)

    # ------------------------------------------------------------------
    def run(self, web: Dict[str, Any]) -> List[Finding]:
        """Checks for one parsed code unit."""
        self._flows()
        self._flags()
        self._kv()
        self._dynamic_sinks()
        self._comparisons()
        if self.ex.spec.name == "bash":
            self._bash_checks()
        if self.ex.spec.name == "php":
            self._php_loose()
            self._php_upload()
            self._php_blacklist()
            self._php_gadgets()
        if self.ex.spec.name in ("c", "cpp"):
            self._c_path_hijack()
        self._web(web)
        self._misc()
        # a standalone API flag is redundant when a data-flow finding already covers the same sink use
        flowed = {(fl.sink_rule, fl.sink_line) for fl in self.flows}
        self.findings = [f for f in self.findings
                         if not (f.finding_type.startswith("api-") and (f.extra.get("rule"), f.line) in flowed and
                                 f.extra.get("sink"))]
        self.findings.sort(key=lambda f: (-SEV_RANK.get(f.severity, 0), f.line))
        return self.findings

    def run_document(self, secrets: List[SecretHit]) -> List[Finding]:
        """Checks over the whole input text (once per file)."""
        self._trojan_source()
        self._secrets(secrets)
        self.findings.sort(key=lambda f: (-SEV_RANK.get(f.severity, 0), f.line))
        return self.findings

    def _flows(self) -> None:
        for fl in self.flows:
            sev = scale_severity(self._sink_sev(fl), fl.source_kind)
            src = SOURCE_LABELS.get(fl.source_kind, fl.source_kind)
            snk = SINK_LABELS.get(fl.sink_kind, fl.sink_kind)
            via = f" (inside {fl.via_call}())" if fl.via_call else ""
            path = " → ".join(f"{clean(s.label)} [L{s.line}]" for s in fl.path)
            desc = (f"Data from {src} ({clean(fl.source)}, line {fl.source_line}) can reach {snk} via "
                    f"{clean(fl.sink)}{via} at line {fl.sink_line}. Path: {path}.")
            if fl.source_kind in OPERATOR_SOURCES:
                desc += " The source is controlled by whoever runs the program, so impact depends on who that is."
            conf = fl.confidence
            guard = self._guard(fl.sink_line)
            if guard is not None:
                gtext, gline = guard
                desc += (f" The sink sits inside a check on line {gline} ({gtext}): confirm whether it really constrains "
                         f"the value (regex anchors, loose comparisons, filters applied once, checks on a different variable).")
                sev = {"critical": "high", "high": "medium", "medium": "low"}.get(sev, sev)
                conf = round(conf * 0.6, 2)
            self.add(Finding(
                finding_type=f"taint-{fl.sink_kind}", title=f"{src[:1].upper() + src[1:]} reaches {snk}", severity=sev,
                line=fl.sink_line, category=fl.sink_kind, evidence=_ev(self.ex, fl.sink_line), description=desc,
                recommendation=REMEDIATION.get(fl.sink_kind, "Validate and encode untrusted data before this use."),
                confidence=conf,
                extra={"source_kind": fl.source_kind, "source_line": fl.source_line, "sink": clean(fl.sink),
                       "function": fl.function, "rule": fl.sink_rule, "via_call": fl.via_call,
                       "path": [{"label": clean(s.label), "line": s.line} for s in fl.path]},
            ), key=("taint", fl.sink_rule, fl.sink_line, fl.source_kind, fl.source_line))

    _VALIDATORS = ("is_numeric", "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit", "filter_var", "preg_match",
                   "in_array", "array_key_exists", "is_int", "isdigit", "isnumeric", "isalnum", "isalpha", "isdecimal",
                   "fullmatch", "re.match", "re.search", "Number.isInteger", "isInteger", "Regex.IsMatch", "IsMatch",
                   "MatchString", "strconv.Atoi", "validators.", "ipaddress.ip_address", "inet_pton", "ip2long",
                   "allowlist", "whitelist", "ALLOWED")

    def _guard(self, line: int) -> Optional[Tuple[str, int]]:
        """A validator call in an enclosing if-condition of the sink at ``line``."""
        ex = self.ex
        spec = ex.spec
        nodes = [cs.node for cs in ex.calls if cs.line == line][:4]
        nodes += [m.node for m in ex.members if m.line == line and m.write][:2]
        for n in nodes:
            p = ex.parent(n)
            hops = 0
            while p is not None and hops < 60:
                hops += 1
                if p.type in spec.function_types:
                    break
                if p.type in ("if_statement", "if_expression", "else_if_clause", "elif_clause", "while_statement"):
                    cond = p.child_by_field_name("condition")
                    if cond is not None and cond.end_byte <= n.start_byte:
                        txt = " ".join(ex.ctx.text(cond, 400).split())
                        if any(v in txt for v in self._VALIDATORS):
                            return short(clean(txt), 90), ex.ctx.line(cond)
                p = ex.parent(p)
        return None

    def _sink_sev(self, fl: TaintFlow) -> str:
        if self._sev_index is None:
            idx: Dict[Tuple[str, int], str] = {}
            for cs in self.ex.calls:
                for h in cs.hits:
                    if h.sink:
                        idx.setdefault((h.rule.id, cs.line), h.severity)
            for m in self.ex.members:
                for h in m.hits:
                    if h.sink:
                        idx.setdefault((h.rule.id, m.line), h.severity)
            self._sev_index = idx
        return self._sev_index.get((fl.sink_rule, fl.sink_line), "high")

    def _flags(self) -> None:
        for cs in self.ex.calls:
            for h in cs.hits:
                if h.flag:
                    self.add(Finding(
                        finding_type=f"api-{h.category}", title=h.flag_title or f"{h.desc} ({cs.name})", severity=h.flag,
                        line=cs.line, category=h.category, evidence=_ev(self.ex, cs.line),
                        description=f"{clean(cs.name)}: {h.desc}." + (f" {h.note}" if h.note else ""),
                        recommendation=GENERIC_FLAG_REMEDIATION.get(h.category, REMEDIATION.get(h.sink or "", "")) or
                        "Review whether this API use is necessary and safe in context.",
                        confidence=h.confidence, extra={"rule": h.rule.id, "api": clean(cs.name), "sink": h.sink},
                    ), key=("flag", h.rule.id, cs.line))
        for m in self.ex.members:
            for h in m.hits:
                if h.flag:
                    self.add(Finding(
                        finding_type=f"api-{h.category}", title=h.flag_title or f"{h.desc} ({m.dotted})", severity=h.flag,
                        line=m.line, category=h.category, evidence=_ev(self.ex, m.line),
                        description=f"{clean(m.dotted)}: {h.desc}." + (f" {h.note}" if h.note else ""),
                        recommendation=GENERIC_FLAG_REMEDIATION.get(h.category, "Review this setting."),
                        confidence=h.confidence, extra={"rule": h.rule.id},
                    ), key=("flag", h.rule.id, m.line))

    def _kv(self) -> None:
        rules: List[KVRule] = list(self.ex.rules.kv)
        if not rules:
            from .rules.common import COMMON_KV

            rules = list(COMMON_KV)
        idx: Dict[str, List[KVRule]] = {}
        for r in rules:
            for k in r.keys:
                idx.setdefault(k.lower(), []).append(r)
        for key, vnode, line, fn in self.ex.kvs:
            k = key.strip().strip("'\"").split(".")[-1].lower()
            cands = idx.get(k)
            if not cands:
                continue
            lit = self.ex._literal(vnode)
            vtext = (lit if lit is not None else self.ex.ctx.text(vnode, 200)).strip().lower()
            vals = {vtext}
            if vnode.type in ("array", "list", "array_creation_expression", "initializer_expression",
                              "implicit_array_creation_expression", "composite_literal", "array_expression", "tuple"):
                for c in vnode.children[:64]:
                    if c.is_named:
                        cl = self.ex._literal(c)
                        if cl is not None:
                            vals.add(cl.strip().lower())
            for r in cands:
                if r.values and not vals & {v.lower() for v in r.values}:
                    continue
                self.add(Finding(
                    finding_type=f"config-{r.category}", title=r.title, severity=r.severity, line=line, category=r.category,
                    evidence=_ev(self.ex, line), description=r.desc + (f" {r.note}" if r.note else ""),
                    recommendation=GENERIC_FLAG_REMEDIATION.get(r.category, "Use the secure default for this setting."),
                    confidence=0.85, extra={"rule": r.id, "key": clean(key)},
                ), key=("kv", r.id, line))

    def _dynamic_sinks(self) -> None:
        """Dangerous sinks called with non-constant data that taint tracking
        could not attribute to a source (e.g. a library function whose callers
        are not in the snippet)."""
        flowed = {(fl.sink_rule, fl.sink_line) for fl in self.flows}
        param_sinks: Dict[Tuple[str, int], Tuple[FunctionInfo, str]] = {}
        if self.engine is not None:
            for f, pname, u in self.engine.param_sink_report():
                param_sinks.setdefault((u.rule_id, u.line), (f, pname))
        callers: Set[str] = set()
        for cs in self.ex.calls:
            if cs.local_target is not None:
                callers.add(cs.local_target.qualname)
        for cs in self.ex.calls:
            for h in cs.hits:
                if not h.sink or h.sink not in DANGEROUS_SINKS_FOR_DYNAMIC or (h.rule.id, cs.line) in flowed:
                    continue
                sargs = getattr(h.rule, "sink_args", None)
                idx = list(sargs) if sargs is not None else list(range(len(cs.args)))
                dyn = [i for i in idx if i < len(cs.args) and self.ex._literal(cs.args[i]) is None]
                if not dyn:
                    continue
                ps = param_sinks.get((h.rule.id, cs.line))
                snk = SINK_LABELS.get(h.sink, h.sink)
                if ps is not None:
                    f, pname = ps
                    if f.qualname in callers:
                        continue  # covered by call-site analysis
                    title = f"Parameter '{pname}' of {f.name}() reaches {snk}"
                    desc = (f"{clean(cs.name)} at line {cs.line} uses parameter '{pname}' of {f.name}(); no caller in this "
                            f"code controls it, so safety depends on how {f.name}() is called elsewhere.")
                    sev = "low" if h.severity not in ("critical",) else "medium"
                    conf = 0.5
                else:
                    title = f"{snk[:1].upper() + snk[1:]} with a non-constant argument"
                    desc = (f"{clean(cs.name)} at line {cs.line} is called with a value built at runtime; its origin could "
                            f"not be traced in this snippet.")
                    sev = "low"
                    conf = 0.35
                self.add(Finding(
                    finding_type=f"dynamic-{h.sink}", title=title, severity=sev, line=cs.line, category=h.sink,
                    evidence=_ev(self.ex, cs.line), description=desc,
                    recommendation=REMEDIATION.get(h.sink, "Validate this value before use."), confidence=conf,
                    extra={"rule": h.rule.id, "api": clean(cs.name)},
                ), key=("dyn", h.rule.id, cs.line))

    def _module_constants(self) -> Dict[str, str]:
        consts: Dict[str, str] = {}
        for key, vnode, _line, fn in self.ex.kvs:
            if fn is self.ex.module_fn or fn.kind in ("class", "module"):
                lit = self.ex._literal(vnode)
                if lit is not None and vnode.type in self.ex.spec.string_types:
                    k = key.split(".")[-1]
                    consts[k] = lit if k not in consts else consts[k]
        return consts

    def _is_client_side(self) -> bool:
        ex = self.ex
        if ex.spec.name not in ("javascript", "typescript", "tsx"):
            return False
        cats = {h.category for cs in ex.calls for h in cs.hits} | {h.category for m in ex.members for h in m.hits}
        if "http-server" in cats or "exec" in cats or "fs-read" in cats or "fs-write" in cats:
            return False
        node_mods = {"fs", "child_process", "express", "http", "https", "net", "path", "os", "koa", "fastify"}
        if any(i.module.replace("node:", "") in node_mods for i in ex.imports):
            return False
        return bool(cats & {"dom-sink", "dom-source", "storage", "messaging", "redirect"}) or ex.ctx.line_offset > 0 \
            or ex.ctx._abs

    def _comparisons(self) -> None:
        ex = self.ex
        client = self._is_client_side()
        consts = self._module_constants()
        pairs: List[Tuple[Any, Any, int, str]] = []
        for left, op, right, node, fn in ex.comparisons:
            pairs.append((left, right, ex.ctx.line(node), "comparison"))
        comps = set(ex.rules.comparators)
        for cs in ex.calls:
            if not cs.raw or len(cs.args) < 2 and not ("." in cs.raw and cs.args):
                continue
            tail = cs.raw.split(".")[-1]
            if cs.raw in comps or tail in comps or any(c.startswith("*.") and tail == c[2:] for c in comps) or \
                    tail in ("equals", "Equals", "compare_digest", "timingSafeEqual", "strcmp", "strncmp", "memcmp",
                             "strcasecmp", "ConstantTimeCompare", "eq"):
                if len(cs.args) >= 2:
                    pairs.append((cs.args[0], cs.args[1], cs.line, cs.name))
                elif cs.args and ex.spec.receiver(cs.callee) is not None:
                    pairs.append((ex.spec.receiver(cs.callee), cs.args[0], cs.line, cs.name))
        ident = set(ex.spec.identifier_types)
        for a, b, line, how in pairs[:2000]:
            la, lb = ex._literal(a), ex._literal(b)
            via = ""
            if la is None and lb is None:
                # `x == ADMIN_PASSWORD` where ADMIN_PASSWORD is a module-level string constant
                for n, other_n in ((a, b), (b, a)):
                    if n.type in ident and ex.ctx.text(n, 80) in consts:
                        if other_n.type in ident and ex.ctx.text(other_n, 80) in consts:
                            break
                        via = ex.ctx.text(n, 80)
                        if n is a:
                            la = consts[via]
                        else:
                            lb = consts[via]
                        break
            if (la is None) == (lb is None):
                continue
            lit, other = (la, b) if la is not None else (lb, a)
            if lit is None or len(lit) < 3 or lit.isdigit() and len(lit) < 4:
                continue
            otext = ex.ctx.text(other, 200).lower()
            if _DOTTED.fullmatch(otext):
                # `code.kind == "x"` compares the kind, not a code: judge the final member only
                otext = re.split(r"\.|->|::", otext)[-1]
            toks = set("".join(ch if ch.isalnum() else " " for ch in otext).split())
            words = CRED_WORDS if client else SERVER_CRED_WORDS
            if not any(w in otext for w in words) and not toks & SHORT_CRED_TOKENS:
                continue
            if lit.lower() in ("get", "post", "put", "delete", "true", "false", "null", "none", "undefined", "admin") and \
                    not client:
                continue
            shown = clean(lit) if self.reveal else mask(clean(lit))
            self.sensitive.append(lit)
            where = "client-side code (anyone can read or bypass it in the browser)" if client else "the code"
            self.add(Finding(
                finding_type="hardcoded-comparison", title="Input compared against a hardcoded value",
                severity="medium" if not client else "high", line=line, category="auth",
                evidence=ex.ctx.line_text(line, 200) if self.reveal else _redact(ex.ctx.line_text(line, 200), lit, shown),
                description=f"'{short(clean(ex.ctx.text(other, 80)), 60)}' is checked against the literal {shown!r}"
                            + (f" (constant {clean(via)})" if via else "") + f" in {where}"
                            f" ({how}). The expected value is visible to anyone who can read the code."
                            + ("" if self.reveal else " Use --reveal to show the literal."),
                recommendation="Keep credentials and authorisation decisions server-side; compare against stored salted "
                               "hashes with a constant-time comparison.",
                confidence=0.7, extra={"compared": clean(ex.ctx.text(other, 80))},
            ), key=("cmp", line, lit))

    _PHP_REQ = ("$_get", "$_post", "$_request", "$_cookie", "$_server", "$_files", "php://input", "json_decode")
    _PHP_HASH = ("md5(", "sha1(", "hash(", "crc32(", "crypt(")
    _PHP_LOOSE_FUNCS = ("strcmp(", "strcasecmp(", "strncmp(", "strncasecmp(")

    def _php_loose(self) -> None:
        """PHP type juggling: ``==`` / ``!=`` on request data, hashes or
        strcmp() results (``'0e1' == '0e2'``, ``0 == 'abc'`` before PHP 8,
        ``strcmp([], 'x') == 0``, ``true == 'anything'`` from json_decode)."""
        ex = self.ex
        env_for = (self.engine.final_env if self.engine is not None else {})
        for left, op, right, node, fn in ex.comparisons[:3000]:
            if op not in ("==", "!=", "<>"):
                continue
            texts = [ex.ctx.text(left, 200), ex.ctx.text(right, 200)]
            low = " ".join(texts).lower()
            env = env_for.get(fn.qualname, {})
            tainted = any(r in low for r in self._PHP_REQ)
            if not tainted:
                for side in (left, right):
                    for n in self._idents(side):
                        if any(o.real and o.kind == "http" for o in env.get(n, ())):
                            tainted = True
                            break
            strcmp = any(f in low for f in self._PHP_LOOSE_FUNCS)
            hashed = any(h in low for h in self._PHP_HASH)
            lits = [ex._literal(x) for x in (left, right)]
            magic = any(isinstance(v, str) and v.lower().startswith("0e") and v[2:].isdigit() for v in lits)
            cred = any(w in low for w in ("pass", "pwd", "token", "hash", "secret", "auth", "key", "code", "otp", "pin",
                                          "admin", "role", "user", "login", "sig"))
            if not (tainted and (cred or strcmp or hashed) or magic or strcmp and tainted):
                continue
            line = ex.ctx.line(node)
            why = []
            if strcmp:
                why.append("strcmp() returns NULL for an array argument and NULL == 0 is true (send pass[]=x)")
            if hashed or magic:
                why.append("hashes starting with '0e' followed by digits compare equal as numbers (magic hashes, "
                           "e.g. md5('240610708'))")
            if tainted and not strcmp:
                why.append("loose == converts types: before PHP 8 0 == 'any-string' is true, and JSON/array input can "
                           "supply true, 0 or [] instead of a string")
            sev = "high" if (strcmp or hashed or magic) and tainted or (tainted and cred) else "medium"
            self.add(Finding(
                finding_type="php-type-juggling", title="Loose comparison on attacker-influenced value (PHP type juggling)",
                severity=sev, line=line, category="auth", evidence=ex.ctx.line_text(line, 200),
                description=f"'{short(clean(ex.ctx.text(node, 120)), 100)}' uses {op}; " + "; ".join(why) + ".",
                recommendation="Use strict === / !== comparisons, hash_equals() for secrets and password_verify() for "
                               "passwords; validate input types (is_string) before comparing.",
                confidence=0.75 if tainted else 0.6, extra={"operator": op},
            ), key=("php-loose", line))

    def _php_upload(self) -> None:
        """move_uploaded_file() whose destination keeps the client's filename:
        explain which (bypassable) checks guard it, the usual webshell route."""
        ex = self.ex
        for cs in ex.calls:
            if cs.raw != "move_uploaded_file" or len(cs.args) < 2:
                continue
            dest = ex.ctx.text(cs.args[1], 300)
            texts = [dest]
            names = set(self._idents(cs.args[1]))
            for a in ex.assigns:
                if a.fn is cs.fn and a.value is not None and ex.ctx.text(a.target, 100) in names:
                    texts.append(ex.ctx.text(a.value, 300))
            joined = " ".join(texts)
            if "$_FILES" not in joined and "['name']" not in joined.replace(" ", "").replace('"', "'"):
                continue
            body = ex.ctx.text(cs.fn.node, 20000) if cs.fn.node is not None else ex.ctx.src[:20000].decode("utf-8", "replace")
            b = body.replace(" ", "").replace('"', "'")
            checks = []
            if "['type']" in b:
                checks.append("checks $_FILES[...]['type'], which is the client-sent Content-Type (just change it in the request)")
            if "getimagesize(" in b or "exif_imagetype(" in b or "finfo_" in b or "mime_content_type(" in b:
                checks.append("checks the file content/magic bytes (prepend GIF89a or use a real image with PHP in a comment/EXIF)")
            if "pathinfo(" in b or "strrpos(" in b or "substr(" in b or "explode('.'" in b or "end(" in b:
                checks.append("checks the extension (try .phtml/.php5/.phar/.pHp, double extensions like x.php.jpg if Apache "
                              "maps them, trailing dot/space, and whether only the first or last dot is checked)")
            if "filesize" in b or "['size']" in b:
                checks.append("limits the size (irrelevant for a small webshell)")
            if not checks:
                checks.append("no type or extension check is visible here: any file, including .php, is stored")
            sev = "high" if len(checks) == 1 and checks[0].startswith("no type") else "medium"
            self.add(Finding(
                finding_type="php-upload", title="Uploaded file stored under the client-supplied name",
                severity=sev, line=cs.line, category="upload", evidence=ex.ctx.line_text(cs.line, 200),
                description="move_uploaded_file() keeps the original filename from $_FILES[...]['name']. If the target "
                            "directory is served by PHP, an uploaded .php file is a webshell. The code " + "; ".join(checks) + ".",
                recommendation="Generate the stored filename server-side, allow-list extensions after normalising, verify "
                               "content with finfo, and store uploads outside the web root or where PHP is not executed.",
                confidence=0.7,
            ), key=("php-upload", cs.line))

    _SHELL_META = (";", "&&", "&", "||", "|", "`", "$(", "\n", ">", "<")

    def _array_strings(self, node, fn, depth: int = 0) -> List[str]:
        """Literal strings (keys for key => value arrays) of an array expression,
        following one variable or array_keys() hop."""
        ex = self.ex
        if node is None or depth > 2:
            return []
        n = node
        while n.type in ex.spec.wrapper_types and n.named_child_count:
            n = n.named_children[0]
        if n.type == "array_creation_expression":
            out = []
            for el in n.named_children:
                if el.type != "array_element_initializer":
                    continue
                kids = el.named_children
                lit = ex._literal(kids[0]) if kids else None
                if lit is not None:
                    out.append(lit)
            return out
        if n.type == "string" or n.type == "encapsed_string":
            lit = ex._literal(n)
            return [lit] if lit is not None else []
        if n.type == "function_call_expression":
            cs = ex.calls_by_id.get(n.id)
            if cs is not None and cs.raw == "array_keys" and cs.args:
                return self._array_strings(cs.args[0], fn, depth + 1)
            return []
        if n.type == "variable_name":
            name = ex.ctx.text(n, 100)
            for a in reversed(ex.assigns):
                if a.fn is fn and a.value is not None and ex.ctx.text(a.target, 100) == name and a.node.start_byte < n.start_byte:
                    return self._array_strings(a.value, fn, depth + 1)
        return []

    def _php_blacklist(self) -> None:
        """str_replace()/preg_replace() blacklists in front of a command or path:
        list what is removed and which classic bypasses remain."""
        ex = self.ex
        for cs in ex.calls:
            if cs.raw not in ("str_replace", "str_ireplace") or not cs.args:
                continue
            items = [x for x in self._array_strings(cs.args[0], cs.fn) if x]
            if not items:
                continue
            removed = set(items)
            if any(m in removed or any(m in i for i in removed) for m in self._SHELL_META):
                toks = (("|", "|"), (";", ";"), ("&&", "&&"), ("||", "||"), ("&", "&"), ("`", "`"), ("$(", "$("),
                        ("\n", "newline (%0a)"))
                blockers = [r for r in removed if r and r.strip() == r]
                left = [label for tok, label in toks if not any(r in tok for r in blockers)]
                spaced = [r for r in removed if len(r) > 1 and r.strip() != r]
                note = ""
                if spaced:
                    note = f" Entries with spaces such as {spaced[0]!r} only match that exact sequence, so the bare character still passes."
                once = " str_replace runs once, so overlapping input can rebuild a removed token." if len(removed) > 1 else ""
                self.add(Finding(
                    finding_type="php-blacklist", title="Command-injection blacklist (bypassable)",
                    severity="medium", line=cs.line, category="validation", evidence=ex.ctx.line_text(cs.line, 200),
                    description=f"Removes {', '.join(repr(r) for r in sorted(removed))}. Still allowed: "
                                f"{', '.join(left) if left else 'none of the usual separators; look for encodings or a second-order path'}." + note + once,
                    recommendation="Use an allow-list (e.g. filter_var(FILTER_VALIDATE_IP)) and escapeshellarg(), or avoid the shell.",
                    confidence=0.8, extra={"removed": sorted(removed), "remaining": left},
                ), key=("php-blacklist", cs.line))

    _SH_BUILTINS = {"echo", "cd", "read", "test", "[", "[[", "local", "export", "set", "unset", "exit", "return", "printf",
                    "source", ".", "eval", "exec", "shift", "true", "false", ":", "declare", "typeset", "trap", "wait", "let",
                    "readonly", "pwd", "type", "command", "getopts", "umask", "alias", "unalias", "builtin", "break",
                    "continue", "mapfile", "readarray", "hash", "jobs", "fg", "bg", "kill", "times", "ulimit", "shopt",
                    "enable", "help", "history", "logout", "popd", "pushd", "dirs", "caller", "compgen", "complete"}
    _WILDCARD_TOOLS = {
        "tar": "tar treats files named '--checkpoint=1' and '--checkpoint-action=exec=sh x.sh' as options",
        "chown": "a file named '--reference=myfile' makes chown copy ownership from a file you own",
        "chmod": "a file named '--reference=myfile' makes chmod copy permissions from a file you own",
        "rsync": "a file named '-e sh x.sh' makes rsync run a command",
        "7z": "a file named '@list' plus a symlink 'list' -> /root/secret makes 7z print the target in an error",
        "7za": "a file named '@list' plus a symlink 'list' -> /root/secret makes 7za print the target in an error",
        "zip": "files named '-T' and '-TT=sh x.sh' make zip run a command",
        "scp": "a file named '-oProxyCommand=sh x.sh' can run a command",
        "cp": "a symlink matched by the glob is followed (and '--preserve' style names become options)",
        "mogrify": "ImageMagick reads '-write /path' or a crafted '*.*' entry as options; a file named '-help' or an MSL/SVG payload runs",
        "convert": "ImageMagick reads a file named like an option, and MSL/SVG/label: inputs can read or write files",
        "rm": "a file named '-rf' or '--' changes what rm deletes",
        "awk": "a file named '-f prog' makes awk run that program file",
    }

    def _bash_checks(self) -> None:
        ex = self.ex
        ctx = ex.ctx
        relative: Dict[str, int] = {}
        sets_path = b"PATH=" in ctx.src
        for cs in ex.calls:
            if cs.node.type != "command":
                continue
            name_node = cs.node.child_by_field_name("name")
            word = name_node.named_children[0] if name_node is not None and name_node.named_child_count else None
            if word is None:
                continue
            if word.type != "word":
                self.add(Finding(
                    finding_type="sh-dynamic-command", title="Program name comes from a variable",
                    severity="medium", line=cs.line, category="exec", evidence=ctx.line_text(cs.line, 200),
                    description=f"The command to run is '{short(clean(ctx.text(word, 80)), 60)}'; whoever controls that value "
                                f"chooses the program.", recommendation="Call programs by absolute path from a fixed list.",
                    confidence=0.7), key=("sh-dyn", cs.line))
                continue
            prog = ctx.text(word, 120).strip()
            base = prog.rsplit("/", 1)[-1]
            if not prog.startswith(("/", "./", "../", "~")) and base not in self._SH_BUILTINS and base and \
                    not base.startswith("$") and base not in [f.name for f in ex.functions]:
                relative.setdefault(base, cs.line)
            # wildcard expansion into option-parsing tools
            if base in self._WILDCARD_TOOLS:
                for a in cs.args:
                    if a.type in ("word", "concatenation") and "*" in ctx.text(a, 300) and \
                            not ctx.text(a, 300).startswith(("'", '"')):
                        self.add(Finding(
                            finding_type="sh-wildcard", title=f"Unquoted wildcard passed to {base} (argument injection)",
                            severity="high", line=cs.line, category="exec", evidence=ctx.line_text(cs.line, 200),
                            description=f"The shell expands '{clean(ctx.text(a, 60))}' to file names before {base} runs, so a "
                                        f"file whose name starts with '-' becomes an option: {self._WILDCARD_TOOLS[base]}. "
                                        f"If a privileged user runs this in a directory you can write to, that is code execution.",
                            recommendation="Prefix globs with ./ (./*) or end options with --, and never run privileged jobs "
                                           "in user-writable directories.",
                            confidence=0.85, extra={"tool": base}), key=("sh-wild", cs.line, base))
                        break
        if relative and not sets_path:
            names = sorted(relative, key=lambda k: relative[k])
            first = relative[names[0]]
            self.add(Finding(
                finding_type="sh-relative-path", title="Commands called without an absolute path (PATH hijack if privileged)",
                severity="low", line=first, category="privilege", evidence=ctx.line_text(first, 200),
                description=f"{', '.join(names[:20])}{' …' if len(names) > 20 else ''} are looked up through $PATH and the "
                            f"script never sets PATH. If it runs as root with a PATH you influence (sudo env_keep/!secure_path, "
                            f"a cron PATH containing a writable directory, a SUID wrapper calling system()), a same-named "
                            f"executable placed earlier in PATH runs as root.",
                recommendation="Set PATH explicitly at the top of privileged scripts and call programs by absolute path.",
                confidence=0.6, extra={"commands": names[:50]}), key=("sh-rel",))
        # [[ $a == $b ]]: an unquoted right-hand side is a glob pattern
        for left, op, right, node, fn in ex.comparisons:
            p = ex.parent(node)
            in_dbl = p is not None and p.type == "test_command" and ctx.text(p, 2) == "[["
            rtype = right.type
            if op in ("==", "=", "!=") and in_dbl and rtype in ("simple_expansion", "expansion"):
                line = ctx.line(node)
                self.add(Finding(
                    finding_type="sh-glob-compare", title="Unquoted right side of == inside [[ ]] is a glob pattern",
                    severity="high", line=line, category="auth", evidence=ctx.line_text(line, 200),
                    description=f"In [[ {clean(ctx.text(left, 40))} {op} {clean(ctx.text(right, 40))} ]] the right side is "
                                f"matched as a pattern, so a value of '*' matches anything. If the user controls it, the check "
                                f"is bypassed, and a secret on the left can be brute-forced one character at a time "
                                f"('a*', 'ab*', ...).",
                    recommendation="Quote the right-hand side: [[ \"$a\" == \"$b\" ]].", confidence=0.85),
                    key=("sh-glob", line))
            elif not in_dbl and p is not None and p.type == "test_command" and \
                    (left.type in ("simple_expansion", "expansion") or rtype in ("simple_expansion", "expansion")):
                line = ctx.line(node)
                self.add(Finding(
                    finding_type="sh-unquoted-test", title="Unquoted variable inside [ ]",
                    severity="low", line=line, category="validation", evidence=ctx.line_text(line, 200),
                    description="Word splitting and globbing apply inside single brackets: an empty value or one with spaces "
                                "changes the test ('x -o 1 -eq 1').",
                    recommendation='Quote variables: [ "$a" = "$b" ].', confidence=0.6), key=("sh-test", line))
        # curl ... | bash
        for n in self._walk_types(("pipeline",)):
            cmds = [c for c in n.named_children if c.type == "command"]
            names = [self.ex.spec.dotted(c, ctx) or "" for c in cmds]
            if len(names) >= 2 and names[-1] in ("bash", "sh", "zsh", "dash", "python", "python3", "perl") and \
                    any(x in ("curl", "wget", "nc", "fetch") for x in names[:-1]):
                line = ctx.line(n)
                self.add(Finding(
                    finding_type="sh-pipe-shell", title="Downloaded content piped into an interpreter",
                    severity="medium", line=line, category="exec", evidence=ctx.line_text(line, 200),
                    description="Whatever the remote host (or anyone who can spoof it) returns is executed directly.",
                    recommendation="Download, verify a checksum/signature, then run.", confidence=0.8), key=("sh-pipe", line))

    def _walk_types(self, types) -> List[Any]:
        out = []
        root = self.ex.root
        if root is None:
            return out
        stack = [root]
        seen = 0
        while stack and seen < 300000:
            n = stack.pop()
            seen += 1
            if n.type in types:
                out.append(n)
            stack.extend(n.children)
        return out

    _PHP_MAGIC = {"__destruct": "is called when the object is garbage-collected",
                  "__wakeup": "runs during unserialize()", "__unserialize": "runs during unserialize()",
                  "__toString": "runs when the object is used as a string",
                  "__call": "runs on an undefined method call", "__get": "runs on an undefined property read",
                  "__set": "runs on an undefined property write", "__invoke": "runs when the object is called"}

    def _php_gadgets(self) -> None:
        """A magic method whose body reaches a dangerous sink is a PHP
        object-injection (POP) gadget: in an app that unserialize()s request
        data, an attacker crafts the serialized object so these run with
        attacker-set properties."""
        ex = self.ex
        by_node = {f.node.id: f for f in ex.functions if f.node is not None}
        for cs in ex.calls:
            fn = cs.fn
            if fn.name not in self._PHP_MAGIC:
                continue
            for h in cs.hits:
                if not h.sink:
                    continue
                self.add(Finding(
                    finding_type="php-pop-gadget",
                    title=f"Object-injection gadget: {fn.name}() reaches {SINK_LABELS.get(h.sink, h.sink)}",
                    severity="high", line=cs.line, category="deserialize", evidence=ex.ctx.line_text(cs.line, 200),
                    description=f"{fn.name}() {self._PHP_MAGIC[fn.name]}, and here it calls {clean(cs.name)} "
                                f"({SINK_LABELS.get(h.sink, h.sink)}) using object properties. If any unserialize() in the "
                                f"app takes request data, a crafted object makes this run with attacker-chosen property "
                                f"values (PHP object injection / POP chain).",
                    recommendation="Never unserialize() untrusted input (use JSON); if you must, pass "
                                   "allowed_classes => false and keep dangerous operations out of magic methods.",
                    confidence=0.7, extra={"method": fn.name, "sink": h.sink}), key=("php-pop", cs.line, h.rule.id))

    def _c_path_hijack(self) -> None:
        """system()/popen()/execlp()/execvp() with a program that is not an
        absolute path resolves it via $PATH; in a SUID binary that is a
        classic privilege escalation."""
        ex = self.ex
        src = ex.ctx.src
        suid = any(k in src for k in (b"setuid", b"seteuid", b"setresuid", b"setgid", b"setresgid", b"setegid"))
        PATH_CALLS = {"system": 0, "popen": 0, "execlp": 0, "execvp": 0, "execvpe": 0, "wordexp": 0}
        for cs in ex.calls:
            base = cs.raw.split(".")[-1] if cs.raw else ""
            if base not in PATH_CALLS or not cs.args:
                continue
            lit = ex._literal(cs.args[0])
            if lit is None:
                continue
            prog = lit.strip()
            first = prog.split()[0] if prog.split() else prog
            relative = bool(first) and not first.startswith(("/", "\\", "."))
            uses_env = first.rsplit("/", 1)[-1] == "env"
            # a bare builtin-ish absolute like /bin/sh -c "<const>" with no PATH lookup of the real prog
            if not relative and not uses_env:
                continue
            sev = "high" if suid else "low"
            why = ("uses env, which finds the program via $PATH" if uses_env
                   else f"runs '{short(clean(first), 40)}' by name, which is resolved through $PATH")
            self.add(Finding(
                finding_type="c-path-hijack", title="Command run via $PATH (PATH hijack if SUID/privileged)",
                severity=sev, line=cs.line, category="exec", evidence=ex.ctx.line_text(cs.line, 200),
                description=f"{base}() {why}." + (" This binary also sets its UID/GID (SUID context), so a program of that "
                            "name placed earlier in $PATH runs with the binary's privileges." if suid else
                            " If this ever runs as a SUID binary or a privileged service, a same-named program earlier in "
                            "$PATH runs with those privileges."),
                recommendation="Call programs by absolute path, reset PATH to a known-safe value, and drop privileges "
                               "before exec where possible.",
                confidence=0.75 if suid else 0.5, extra={"call": base, "suid": suid}), key=("c-path", cs.line))

    def _idents(self, node) -> List[str]:
        out: List[str] = []
        stack = [node]
        seen = 0
        ident = set(self.ex.spec.identifier_types)
        while stack and seen < 200:
            n = stack.pop()
            seen += 1
            if n.type in ident:
                out.append(self.ex.ctx.text(n, 100))
            stack.extend(n.children)
        return out

    def _trojan_source(self) -> None:
        lines = self.ex.ctx.lines
        bad: List[int] = []
        for i, raw in enumerate(lines[:200000], 1):
            if any(ch.encode("utf-8") in raw for ch in BIDI_CHARS):
                bad.append(i + (0 if self.ex.ctx._abs else self.ex.ctx.line_offset))
        if bad:
            self.add(Finding(
                finding_type="trojan-source", title="Unicode bidirectional control characters in source",
                severity="high", line=bad[0], category="evasion", evidence=self.ex.ctx.line_text(bad[0], 200),
                description=f"Lines {', '.join(map(str, bad[:10]))} contain bidi override/isolate characters that can make "
                            f"code display differently from how it executes (CVE-2021-42574). They are shown as ␣ here.",
                recommendation="Remove bidi control characters from code; enable compiler/linter warnings for them.",
                confidence=0.95, extra={"lines": bad[:50]},
            ))

    def _secrets(self, secrets: List[SecretHit]) -> None:
        for s in secrets:
            self.add(Finding(
                finding_type="secret", title=s.title, severity=s.severity if s.severity in SEV_RANK else "medium",
                line=s.line, category="secret", evidence=s.evidence,
                description=f"Possible hardcoded secret ({s.engine}): {s.shown}" + (f". {s.note}" if s.note else ""),
                recommendation="Move secrets to a secret manager or environment configuration and rotate any value that "
                               "was committed.",
                confidence=s.confidence, extra={"rule": s.rule, "engine": s.engine, "value": s.shown},
            ), key=("secret", s.rule, s.line, s.shown))

    def _web(self, web: Dict[str, Any]) -> None:
        for ml in web.get("message_listeners", []):
            if not ml.get("checks_origin"):
                self.add(Finding(
                    finding_type="postmessage-no-origin", title="message handler does not check event.origin",
                    severity="medium", line=ml["line"], category="messaging", evidence=_ev(self.ex, ml["line"]),
                    description=f"{ml['function']} handles postMessage data without checking the sender's origin, so any "
                                f"page that can obtain a reference to this window can send it messages.",
                    recommendation=GENERIC_FLAG_REMEDIATION["messaging"], confidence=0.7,
                ))

    def _misc(self) -> None:
        ex = self.ex
        if ex.unsafe_blocks:
            self.add(Finding(
                finding_type="rust-unsafe", title=f"{len(ex.unsafe_blocks)} unsafe block(s)", severity="info",
                line=ex.unsafe_blocks[0], category="memory", evidence=_ev(ex, ex.unsafe_blocks[0]),
                description="Rust memory-safety guarantees are suspended inside unsafe blocks (lines "
                            + ", ".join(map(str, ex.unsafe_blocks[:10])) + ").",
                recommendation="Keep unsafe blocks minimal and document the invariants they rely on.", confidence=1.0,
            ))
        for cs in ex.calls:
            if cs.ptr_call:
                self.add(Finding(
                    finding_type="function-pointer-cast", title="Call through a cast function pointer", severity="info",
                    line=cs.line, category="memory", evidence=_ev(ex, cs.line),
                    description="Code is executed at an address obtained by casting another value to a function pointer.",
                    recommendation="Make sure the target address comes from a trusted, correctly typed function.",
                    confidence=0.8,
                ), key=("ptr", cs.line))


def _redact(text: str, raw: str, shown: str) -> str:
    return text.replace(raw, shown) if raw and raw in text else text
