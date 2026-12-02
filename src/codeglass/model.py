"""Data model shared by the analysers and the renderers. Everything here is
plain data: dataclasses that serialise to JSON via ``to_dict``."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # info=0 .. critical=4


def sev_at_least(sev: str, minimum: str) -> bool:
    return SEV_RANK.get(sev, 0) >= SEV_RANK.get(minimum, 0)


def max_sev(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, 0) >= SEV_RANK.get(b, 0) else b


CATEGORY_LABELS: Dict[str, str] = {
    "exec": "Shell / process execution",
    "code-eval": "Dynamic code evaluation",
    "network": "Network sockets",
    "http-client": "Outbound HTTP requests",
    "http-server": "HTTP server / request handling",
    "fs-read": "File reads",
    "fs-write": "File writes / deletes / permissions",
    "fs": "Filesystem (other)",
    "sql": "SQL / database",
    "nosql": "NoSQL / document database",
    "crypto": "Cryptography / hashing",
    "deserialize": "Deserialization",
    "env": "Environment / secret access",
    "memory": "Raw memory / pointers",
    "process": "Process & thread manipulation",
    "registry": "Windows registry",
    "privilege": "Privileges / tokens / identity",
    "auth": "Authentication / sessions",
    "dom-sink": "DOM write sinks",
    "dom-source": "Browser-controlled input",
    "storage": "Browser storage / cookies",
    "messaging": "Cross-window messaging",
    "encoding": "Encoding / decoding / obfuscation",
    "reflection": "Reflection / dynamic loading",
    "input": "User / process input",
    "template": "Templates / rendering",
    "ldap": "LDAP / directory services",
    "xml": "XML parsing",
    "recon": "Host reconnaissance",
    "evasion": "Anti-analysis / defence evasion",
    "persistence": "Persistence",
    "keylogging": "Input capture",
    "random": "Randomness",
    "concurrency": "Threads / async / subprocess pools",
    "ipc": "IPC / pipes / shared memory",
    "redirect": "Redirects / navigation",
    "logging": "Logging / output",
    "regex": "Regular expressions",
    "exploit": "Exploit development helpers",
    "ssh": "SSH / remote administration",
    "email": "Email",
    "dns": "DNS",
    "compression": "Archives / compression",
    "file-include": "File inclusion (include/require)",
    "upload": "File uploads",
    "output": "Response output",
    "validation": "Validation / escaping",
}

# Display order for the behaviour section: most security-relevant first.
CATEGORY_ORDER = [
    "exec", "code-eval", "file-include", "upload", "process", "memory", "deserialize", "sql", "nosql", "ldap", "xml",
    "template", "dom-sink", "redirect", "messaging", "dom-source", "input", "http-server",
    "http-client", "network", "ssh", "dns", "email", "fs-write", "fs-read", "fs", "env", "auth",
    "crypto", "random", "privilege", "registry", "persistence", "keylogging", "evasion", "recon",
    "reflection", "encoding", "storage", "exploit", "ipc", "concurrency", "compression", "regex",
    "output", "validation", "logging",
]

SINK_LABELS: Dict[str, str] = {
    "command": "OS command execution",
    "code": "code evaluation",
    "sql": "SQL query",
    "nosql": "NoSQL query",
    "path": "file path",
    "file-write": "file write content",
    "deserialize": "deserialization",
    "ssrf": "outbound request URL (SSRF)",
    "xss": "HTML/DOM output (XSS)",
    "redirect": "redirect / navigation target",
    "format": "format string",
    "memory": "unbounded memory copy",
    "ldap": "LDAP query",
    "xpath": "XPath query",
    "template": "template source (SSTI)",
    "header": "HTTP header",
    "xml": "XML parser input (XXE)",
    "regex": "regular expression (ReDoS)",
    "log": "log output",
    "reflection": "reflection / dynamic load",
    "email": "email header/body",
}

SOURCE_LABELS: Dict[str, str] = {
    "http": "HTTP request data",
    "argv": "command-line argument",
    "stdin": "standard input",
    "env": "environment variable",
    "network": "network data",
    "file": "file contents",
    "dom": "browser URL/DOM data",
    "message": "postMessage data",
    "storage": "browser storage/cookie",
    "db": "database result",
    "param": "function parameter",
    "user": "user input",
}


@dataclass
class ImportInfo:
    module: str
    names: List[str] = field(default_factory=list)
    alias: Optional[str] = None
    line: int = 0
    kind: str = "import"
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ParamInfo:
    name: str
    type: str = ""
    decorators: List[str] = field(default_factory=list)
    source: str = ""  # taint source kind when this parameter carries untrusted data

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FunctionInfo:
    name: str
    qualname: str
    kind: str
    line: int
    end_line: int
    params: List[ParamInfo] = field(default_factory=list)
    parent_class: Optional[str] = None
    decorators: List[str] = field(default_factory=list)
    is_async: bool = False
    calls: List[str] = field(default_factory=list)  # distinct callee names in call order
    local_calls: List[str] = field(default_factory=list)  # callees that are functions in this file
    categories: List[str] = field(default_factory=list)
    loops: int = 0
    branches: int = 0
    returns: int = 0
    try_blocks: int = 0
    recursive: bool = False
    complexity: int = 1
    is_entry: bool = False
    entry_reason: str = ""
    route: str = ""
    summary: str = ""
    # internal (not serialised)
    node: Any = field(default=None, repr=False, compare=False)
    body: Any = field(default=None, repr=False, compare=False)
    parent_qualname: Optional[str] = field(default=None, repr=False)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "qualname": self.qualname,
            "kind": self.kind,
            "line": self.line,
            "end_line": self.end_line,
            "params": [p.to_dict() for p in self.params],
            "class": self.parent_class,
            "decorators": self.decorators,
            "async": self.is_async,
            "calls": self.calls,
            "local_calls": self.local_calls,
            "categories": self.categories,
            "loops": self.loops,
            "branches": self.branches,
            "returns": self.returns,
            "try_blocks": self.try_blocks,
            "recursive": self.recursive,
            "complexity": self.complexity,
            "entry_point": self.is_entry,
            "entry_reason": self.entry_reason,
            "route": self.route,
            "summary": self.summary,
        }


@dataclass
class ClassInfo:
    name: str
    kind: str
    line: int
    end_line: int
    bases: List[str] = field(default_factory=list)
    methods: List[str] = field(default_factory=list)
    decorators: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Tag:
    """One recognised API use: the core 'what does this line do' fact."""

    rule_id: str
    category: str
    api: str
    description: str
    line: int
    function: Optional[str] = None
    note: str = ""
    confidence: float = 1.0
    evidence: str = ""
    sink: Optional[str] = None
    source: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FlowStep:
    label: str
    line: int

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TaintFlow:
    source_kind: str
    source: str
    source_line: int
    sink_kind: str
    sink: str
    sink_rule: str
    sink_line: int
    function: Optional[str]
    path: List[FlowStep] = field(default_factory=list)
    confidence: float = 0.8
    via_call: Optional[str] = None  # set when the sink is inside a called local function

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


@dataclass
class Route:
    method: str
    path: str
    handler: str
    line: int
    framework: str = ""
    params: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    """A security-relevant flag. Serialises to the shared cross-tool finding
    schema used by imhasin's other tools (scansecret-core schema 1.0)."""

    finding_type: str
    title: str
    severity: str
    line: int
    category: str
    evidence: str = ""
    description: str = ""
    recommendation: str = ""
    confidence: float = 0.8
    file: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            self.severity = "info"
        try:
            self.confidence = max(0.0, min(1.0, float(self.confidence)))
        except (TypeError, ValueError):
            self.confidence = 0.5

    def to_schema(self, target: str, timestamp: str) -> dict:
        meta = {
            "title": self.title,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "confidence": round(self.confidence, 2),
        }
        meta.update(self.extra)
        loc = f"{self.file}:{self.line}" if self.file else f"line {self.line}"
        return {
            "target": f"{target}#{loc}" if target else loc,
            "finding_type": self.finding_type,
            "severity": self.severity,
            "evidence": self.evidence,
            "timestamp": timestamp,
            "description": self.description or self.title,
            "recommendation": self.recommendation,
            "metadata": meta,
        }


@dataclass
class StringFact:
    kind: str
    value: str
    line: int
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ParseQuality:
    error_nodes: int = 0
    missing_nodes: int = 0
    error_ratio: float = 0.0
    recovered_calls: int = 0
    timed_out: bool = False
    truncated: bool = False
    error_lines: List[int] = field(default_factory=list)

    @property
    def status(self) -> str:
        if self.timed_out:
            return "timeout"
        if self.error_nodes == 0 and self.missing_nodes == 0:
            return "clean"
        if self.error_ratio < 0.25:
            return "partial"
        return "poor"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["status"] = self.status
        return d


@dataclass
class Analysis:
    path: str
    language: str
    language_display: str
    detected_by: str
    lines: int
    size: int
    quality: ParseQuality = field(default_factory=ParseQuality)
    imports: List[ImportInfo] = field(default_factory=list)
    functions: List[FunctionInfo] = field(default_factory=list)
    classes: List[ClassInfo] = field(default_factory=list)
    call_graph: Dict[str, List[str]] = field(default_factory=dict)
    tags: List[Tag] = field(default_factory=list)
    flows: List[TaintFlow] = field(default_factory=list)
    routes: List[Route] = field(default_factory=list)
    web: Dict[str, Any] = field(default_factory=dict)
    strings: List[StringFact] = field(default_factory=list)
    comments: List[StringFact] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    archetypes: List[Dict[str, Any]] = field(default_factory=list)
    entry_points: List[str] = field(default_factory=list)
    trust_boundaries: Dict[str, List[str]] = field(default_factory=dict)
    summary: List[str] = field(default_factory=list)
    outline: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    embedded: List[str] = field(default_factory=list)
    llm_explanation: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "language": self.language,
            "language_display": self.language_display,
            "detected_by": self.detected_by,
            "lines": self.lines,
            "bytes": self.size,
            "parse_quality": self.quality.to_dict(),
            "summary": self.summary,
            "program_kind": [k.get("kind") for k in self.archetypes],
            "entry_points": self.entry_points,
            "execution_outline": self.outline,
            "imports": [i.to_dict() for i in self.imports],
            "classes": [c.to_dict() for c in self.classes],
            "functions": [f.to_dict() for f in self.functions],
            "call_graph": self.call_graph,
            "behaviors": [t.to_dict() for t in self.tags],
            "data_flows": [f.to_dict() for f in self.flows],
            "routes": [r.to_dict() for r in self.routes],
            "web": self.web,
            "strings": [s.to_dict() for s in self.strings],
            "comments": [c.to_dict() for c in self.comments],
            "trust_boundaries": self.trust_boundaries,
            "embedded_units": self.embedded,
            "notes": self.notes,
            "llm_explanation": self.llm_explanation,
        }
