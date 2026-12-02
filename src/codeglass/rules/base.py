"""Rule primitives and the pattern matcher.

A rule pattern is a dotted name. Matching is done on whole segments, never
with regular expressions, so a hostile identifier cannot cause catastrophic
backtracking:

* ``subprocess.run``      - exact match of the (alias-resolved) dotted name
* ``*.innerHTML``         - leading ``*`` = any number (0+) of leading segments,
                            so it matches ``innerHTML`` and ``el.innerHTML``
* ``os.*``                - trailing ``*`` = one or more trailing segments
* ``*.Command.new.*``     - both: the middle run must appear somewhere

Names are normalised before matching: ``::``, ``->`` and ``?.`` become ``.``,
call parentheses and arguments are dropped (``a.b().c`` -> ``a.b.c``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# A check receives a CallView and returns None (keep as-is), {"skip": True}
# (rule does not apply), or a dict of overrides: severity, note, sink, flag,
# flag_title, desc, confidence.
Check = Callable[["CallView"], Optional[Dict[str, Any]]]

SHELLS = {
    "sh", "/bin/sh", "bash", "/bin/bash", "/usr/bin/bash", "zsh", "/bin/zsh", "dash", "/bin/dash",
    "ksh", "csh", "tcsh", "fish", "busybox", "/bin/busybox", "cmd", "cmd.exe", "c:\\windows\\system32\\cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe", "/usr/bin/env", "env",
}
SHELL_FLAGS = {"-c", "/c", "/k", "-command", "-encodedcommand", "-enc", "-e", "-ec", "/r"}


@dataclass
class CallView:
    """What a rule ``check`` may inspect about one call site."""

    name: str
    args: List[Optional[str]]  # literal string/number value per positional arg, None if dynamic
    arg_texts: List[str]
    kwargs: Dict[str, Optional[str]]  # keyword -> literal value (None if dynamic)
    kw_texts: Dict[str, str]
    root_args: List[Optional[str]] = field(default_factory=list)  # literal args of the chain's first call
    chain_args: List[Optional[str]] = field(default_factory=list)  # literal args of every call in the chain
    language: str = ""
    arg_types: List[str] = field(default_factory=list)  # declared type of identifier args ("" if unknown)
    receiver_type: str = ""

    def arg_type(self, i: int) -> str:
        return self.arg_types[i] if 0 <= i < len(self.arg_types) else ""

    def arg(self, i: int) -> Optional[str]:
        return self.args[i] if 0 <= i < len(self.args) else None

    def arg_text(self, i: int) -> str:
        return self.arg_texts[i] if 0 <= i < len(self.arg_texts) else ""

    def kw_is(self, name: str, *values: str) -> bool:
        v = self.kwargs.get(name)
        if v is None:
            t = self.kw_texts.get(name, "")
            return t.strip() in values
        return v in values

    def any_literal_in(self, values: Iterable[str]) -> bool:
        vs = {v.lower() for v in values}
        return any(a is not None and a.lower() in vs for a in self.args + self.chain_args)

    def mentions_shell(self) -> bool:
        lits = [a for a in self.args + self.root_args + self.chain_args if a is not None]
        low = [a.strip().lower() for a in lits]
        if any(a in SHELLS for a in low):
            return True
        # "sh -c ..." / "cmd /c ..." passed as one string
        for a in low:
            first = a.split(" ", 1)[0]
            if first in SHELLS and (" -c" in a or " /c" in a or " -enc" in a or " -command" in a):
                return True
        return False


class Pattern:
    __slots__ = ("raw", "segs", "lead", "trail")

    def __init__(self, raw: str):
        self.raw = raw
        segs = normalize_name(raw).split(".")
        self.lead = bool(segs) and segs[0] == "*"
        self.trail = len(segs) > 1 and segs[-1] == "*"
        if self.lead:
            segs = segs[1:]
        if self.trail:
            segs = segs[:-1]
        if not segs or any(s in ("", "*") for s in segs):
            raise ValueError(f"bad rule pattern {raw!r}")
        self.segs = tuple(segs)

    @property
    def key(self) -> Optional[str]:
        """Index key: the last literal segment, when the name must end with it."""
        return None if self.trail else self.segs[-1]

    def matches(self, segs: Sequence[str]) -> bool:
        p = self.segs
        m = len(p)
        n = len(segs)
        if not self.lead and not self.trail:
            return n == m and tuple(segs) == p
        if self.lead and not self.trail:
            return n >= m and tuple(segs[n - m:]) == p
        if not self.lead and self.trail:
            return n > m and tuple(segs[:m]) == p
        for i in range(0, n - m):
            if tuple(segs[i:i + m]) == p:
                return True
        return False


def normalize_name(name: str) -> str:
    s = name.replace("::", ".").replace("->", ".").replace("?.", ".")
    out = []
    depth = 0
    for ch in s:  # drop (...) and <...> generic args; linear scan
        if ch in "(<[":
            depth += 1
            continue
        if ch in ")>]":
            depth = max(0, depth - 1)
            continue
        if depth == 0 and not ch.isspace():
            out.append(ch)
    s = "".join(out)
    while ".." in s:
        s = s.replace("..", ".")
    return s.strip(".")


@dataclass
class ApiRule:
    """A call (or constructor) the engine recognises."""

    id: str
    patterns: Tuple[str, ...]
    category: str
    desc: str
    sink: Optional[str] = None
    sink_args: Optional[Tuple[int, ...]] = None  # positional indexes that matter; None = all args
    sink_kwargs: Optional[Tuple[str, ...]] = None  # keyword args that matter for the sink
    source: Optional[str] = None  # call returns untrusted data of this kind
    out_args: Optional[Tuple[int, ...]] = None  # args written by the call (source fills them / propagates into them)
    severity: str = "info"  # severity used when this sink is reached by untrusted data (scaled by source)
    flag: Optional[str] = None  # emit a standalone finding at this severity whenever seen
    flag_title: str = ""
    note: str = ""
    check: Optional[Check] = None
    confidence: float = 1.0
    sanitizer: bool = False  # call's return value is considered clean
    compiled: Tuple[Pattern, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.patterns, str):
            self.patterns = (self.patterns,)
        self.compiled = tuple(Pattern(p) for p in self.patterns)


@dataclass
class MemberRule:
    """A property read/write the engine recognises (``location.hash``,
    ``el.innerHTML = ...``, ``request.args``)."""

    id: str
    patterns: Tuple[str, ...]
    category: str
    desc: str
    mode: str = "read"  # read | write | any
    source: Optional[str] = None
    sink: Optional[str] = None
    severity: str = "info"
    flag: Optional[str] = None
    flag_title: str = ""
    note: str = ""
    confidence: float = 1.0
    compiled: Tuple[Pattern, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.patterns, str):
            self.patterns = (self.patterns,)
        self.compiled = tuple(Pattern(p) for p in self.patterns)


@dataclass
class KVRule:
    """A keyword argument / object-literal key with a suspicious value
    (``verify=False``, ``InsecureSkipVerify: true``)."""

    id: str
    keys: Tuple[str, ...]
    values: Tuple[str, ...]  # literal texts (lower-cased compare); empty tuple = any value
    category: str
    title: str
    severity: str
    desc: str
    note: str = ""


@dataclass
class ParamSourceRule:
    """Parameters whose declared type marks them as untrusted (``*http.Request``)."""

    type_contains: Tuple[str, ...]
    source: str
    desc: str


@dataclass
class ImportHint:
    module: str  # exact module or prefix (``a.b`` matches ``a.b`` and ``a.b.c``)
    category: str
    desc: str


class RuleIndex:
    """Fast lookup of ApiRule / MemberRule by the last segment of a name."""

    def __init__(self, rules: Sequence[Any]):
        self.rules = list(rules)
        self.by_key: Dict[str, List[Tuple[Pattern, Any]]] = {}
        self.unkeyed: List[Tuple[Pattern, Any]] = []
        seen = set()
        for r in self.rules:
            if r.id in seen:
                raise ValueError(f"duplicate rule id {r.id}")
            seen.add(r.id)
            for p in r.compiled:
                if p.key is None:
                    self.unkeyed.append((p, r))
                else:
                    self.by_key.setdefault(p.key, []).append((p, r))

    def match(self, names: Iterable[str]) -> List[Tuple[Any, str]]:
        """Return (rule, matched_name) for every rule matching any candidate
        name, first candidate winning per rule."""
        out: List[Tuple[Any, str]] = []
        got = set()
        for name in names:
            if not name:
                continue
            segs = name.split(".")
            if len(segs) > 64:
                segs = segs[-64:]
            for p, r in self.by_key.get(segs[-1], ()):
                if r.id not in got and p.matches(segs):
                    got.add(r.id)
                    out.append((r, name))
            for p, r in self.unkeyed:
                if r.id not in got and p.matches(segs):
                    got.add(r.id)
                    out.append((r, name))
        return out


@dataclass
class LanguageRules:
    """Everything one language contributes to the engine."""

    language: str
    api: List[ApiRule] = field(default_factory=list)
    members: List[MemberRule] = field(default_factory=list)
    kv: List[KVRule] = field(default_factory=list)
    param_sources: List[ParamSourceRule] = field(default_factory=list)
    imports: List[ImportHint] = field(default_factory=list)
    # method names that copy argument taint into their receiver (list.append ...)
    receiver_propagators: Tuple[str, ...] = ()
    # comparison helpers like strcmp / equals: name -> compares args (all)
    comparators: Tuple[str, ...] = ()
    # names that, when they are the callee root, mark a route registration
    route_methods: Tuple[str, ...] = ()
    _api_index: Optional[RuleIndex] = field(default=None, repr=False)
    _member_index: Optional[RuleIndex] = field(default=None, repr=False)

    @property
    def api_index(self) -> RuleIndex:
        if self._api_index is None:
            self._api_index = RuleIndex(self.api)
        return self._api_index

    @property
    def member_index(self) -> RuleIndex:
        if self._member_index is None:
            self._member_index = RuleIndex(self.members)
        return self._member_index

    def import_hint(self, module: str) -> Optional[ImportHint]:
        best: Optional[ImportHint] = None
        for h in self.imports:
            if module == h.module or module.startswith(h.module + ".") or module.startswith(h.module + "/"):
                if best is None or len(h.module) > len(best.module):
                    best = h
        return best


def prefixed(rules: Sequence[ApiRule], prefix: str, id_prefix: str, keep_bare: bool = False) -> List[ApiRule]:
    """Re-use a shared catalogue (e.g. libc, WinAPI) under a namespace
    (``libc::system`` in Rust, ``syscall.Exec`` in Go)."""
    out = []
    for r in rules:
        pats = []
        for p in r.patterns:
            bare = p.lstrip("*.")
            pats.append(f"{prefix}.{bare}")
            if keep_bare:
                pats.append(p)
        out.append(ApiRule(
            id=f"{id_prefix}.{r.id.split('.', 1)[-1]}", patterns=tuple(dict.fromkeys(pats)), category=r.category,
            desc=r.desc, sink=r.sink, sink_args=r.sink_args, sink_kwargs=r.sink_kwargs, source=r.source,
            out_args=r.out_args, severity=r.severity, flag=r.flag, flag_title=r.flag_title, note=r.note,
            check=r.check, confidence=r.confidence, sanitizer=r.sanitizer,
        ))
    return out
