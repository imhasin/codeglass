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
            self.add(Finding(
                finding_type=f"taint-{fl.sink_kind}", title=f"{src[:1].upper() + src[1:]} reaches {snk}", severity=sev,
                line=fl.sink_line, category=fl.sink_kind, evidence=_ev(self.ex, fl.sink_line), description=desc,
                recommendation=REMEDIATION.get(fl.sink_kind, "Validate and encode untrusted data before this use."),
                confidence=fl.confidence,
                extra={"source_kind": fl.source_kind, "source_line": fl.source_line, "sink": clean(fl.sink),
                       "function": fl.function, "rule": fl.sink_rule, "via_call": fl.via_call,
                       "path": [{"label": clean(s.label), "line": s.line} for s in fl.path]},
            ), key=("taint", fl.sink_rule, fl.sink_line, fl.source_kind, fl.source_line))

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
