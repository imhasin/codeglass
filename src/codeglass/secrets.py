"""Hardcoded-secret detection.

Two layers:

* ``scansecret-core`` (optional extra ``codeglass[secrets]``): the shared
  detection engine used by imhasin's other tools. When installed it scans
  the whole text.
* A small built-in layer that is always on: high-signal token formats and
  AST key/value pairs (``password = "..."``, ``{apiKey: "..."}``) that the
  extractor already found.

Values are masked in every output unless the operator passes ``--reveal``.
Raw values are kept only in memory (never serialised) so the opt-in LLM
layer can redact them before anything leaves the machine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .textsafe import clean, mask, short

MAX_SCAN = 4 * 1024 * 1024
MAX_HITS = 5000

_TOKEN_RULES: List[Tuple[str, str, str, "re.Pattern[str]"]] = [
    ("aws-access-key-id", "AWS access key ID", "high", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    ("github-fine-grained", "GitHub fine-grained token", "high", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b")),
    ("gitlab-token", "GitLab token", "high", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,64}\b")),
    ("slack-token", "Slack token", "high", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,200}\b")),
    ("slack-webhook", "Slack webhook URL", "medium",
     re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,120}")),
    ("stripe-secret", "Stripe secret key", "high", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{24,99}\b")),
    ("google-api-key", "Google API key", "medium", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("anthropic-key", "Anthropic API key", "high", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,200}\b")),
    ("openai-key", "OpenAI API key", "high", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,200}T3BlbkFJ[A-Za-z0-9_-]{10,200}\b")),
    ("npm-token", "npm token", "high", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("sendgrid-key", "SendGrid API key", "high", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("twilio-key", "Twilio API key", "medium", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("discord-webhook", "Discord webhook URL", "medium",
     re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{5,30}/[A-Za-z0-9_-]{20,100}")),
    ("private-key", "Private key block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("conn-string-password", "Connection string with a password", "high",
     re.compile(r"(?i)\b(?:password|pwd)\s{0,3}=\s{0,3}([^;'\"\s]{4,128})(?=;|'|\"|$)")),
    ("url-credentials", "Credentials embedded in a URL", "medium",
     re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{1,64}:[^\s:/@\"'<>]{1,128}@[A-Za-z0-9.-]{1,253}")),
]

SECRET_KEY_WORDS = ("password", "passwd", "pwd", "passphrase", "secret", "api_key", "apikey", "api-key", "access_key",
                    "accesskey", "secret_key", "secretkey", "private_key", "privatekey", "client_secret", "clientsecret",
                    "auth_token", "authtoken", "access_token", "accesstoken", "bearer", "token", "credentials", "jwt_secret",
                    "signing_key", "encryption_key", "enc_key", "aes_key", "hmac_key", "db_pass", "connectionstring",
                    "connection_string", "conn_str", "connstr", "session_secret", "cookie_secret", "master_key", "license_key")
PLACEHOLDERS = ("changeme", "change_me", "example", "your_", "your-", "<", "${", "{{", "%s", "xxx", "***", "todo", "placeholder",
                "dummy", "redacted", "none", "null", "undefined", "test", "sample", "process.env", "os.environ", "getenv",
                "env(", "insert", "replace")
# option values that are never secrets (fetch credentials: "include", auth scheme names ...)
ENUM_VALUES = {"include", "omit", "same-origin", "true", "false", "required", "optional", "bearer", "basic", "digest", "none",
               "password", "token", "secret", "text", "hidden", "string", "number", "yes", "no", "on", "off", "enabled",
               "disabled", "default", "auto", "plain", "md5", "sha1", "sha256", "bcrypt", "hs256", "rs256"}
NOT_SECRET_KEYS = ("token_type", "tokentype", "token_url", "tokenurl", "password_field", "passwordfield", "password_hint",
                   "secret_name", "secretname", "token_endpoint", "password_reset", "passwordreset", "secret_ref",
                   "tokenizer", "max_token", "token_count", "token_len", "csrf_token_name", "password_label",
                   "password_input", "password_policy", "password_length", "min_password", "token_header", "token_key",
                   "token_name", "keyword", "keypress", "keydown", "keyup", "keys", "key_name", "keyname")


@dataclass
class SecretHit:
    rule: str
    title: str
    severity: str
    line: int
    shown: str  # masked unless reveal
    confidence: float
    engine: str  # scansecret | builtin | ast
    evidence: str = ""
    note: str = ""
    raw: str = field(default="", repr=False)  # in-memory only, never serialised


def _placeholder(v: str) -> bool:
    low = v.lower()
    if len(v) < 4 or len(set(v)) <= 2:
        return True
    return any(p in low for p in PLACEHOLDERS)


_NOT_SECRET_NORM = {"".join(ch for ch in n if ch.isalnum()) for n in NOT_SECRET_KEYS}


# names that hold counts, limits or collections of secret-ish *names*, not secrets
_COUNT_PREFIXES = ("max", "min", "num", "n_", "count", "len", "total", "limit", "is_", "has_", "use_", "allow", "enable",
                   "require", "show", "not_", "no_")
_COLLECTION_SUFFIXES = ("rules", "keys", "words", "names", "types", "patterns", "fields", "labels", "kinds", "regex",
                        "regexes", "re", "list", "set", "map", "len", "length", "count", "limit", "size", "ttl", "timeout",
                        "expiry", "expires", "expires_in", "url", "uri", "endpoint", "path", "file", "env", "var", "header",
                        "prefix", "suffix", "format", "id_field", "param", "params", "column")
WEAK_KEYS = ("pass", "pw", "key", "auth")
_IDENT_WORD = re.compile(r"[a-z][a-z0-9]{0,40}(?:[-_.][a-z0-9]{1,40}){0,8}")
_NUMBERISH = re.compile(r"[0-9][0-9_.,]{0,40}")
_PROSE = re.compile(r"[A-Za-z][A-Za-z'’/,.()-]{0,40}(?: [A-Za-z'’/,.()-]{1,40}){1,30}")


def _norm_key(key: str) -> str:
    k = key.lower().strip("\"'`$@_ :")
    return k.split(".")[-1]


def _key_is_secret(key: str) -> bool:
    k = _norm_key(key)
    if not k or "".join(ch for ch in k if ch.isalnum()) in _NOT_SECRET_NORM:
        return False
    if k in WEAK_KEYS:
        return True
    parts = [p for p in re.split(r"[_\-]", k) if p] if len(k) <= 200 else []
    if parts and (k.startswith(_COUNT_PREFIXES) or parts[-1] in _COLLECTION_SUFFIXES):
        return False
    return any(w in k for w in SECRET_KEY_WORDS)


def _value_not_secret(key: str, v: str) -> bool:
    """Values that cannot be credentials whatever the name says."""
    if len(v) <= 64 and _NUMBERISH.fullmatch(v):
        return True  # 16_000, 3600, 1.5
    if len(v) <= 2000 and _PROSE.fullmatch(v) and not any(ch.isdigit() for ch in v):
        return True  # "Authentication / sessions", "handles authentication"
    if _norm_key(key) in ("key", "auth") and len(v) <= 400 and _IDENT_WORD.fullmatch(v):
        return True  # key="taint", sort keys, dict keys, auth="jwt"
    return False


_UNSET = object()
_ENGINE: Any = _UNSET


def _scansecret_engine():
    global _ENGINE
    if _ENGINE is not _UNSET:
        return _ENGINE
    try:
        from scansecret_core.detectors.engine import Engine, EngineOptions
        from scansecret_core.detectors.rules import load_ruleset

        _ENGINE = Engine(load_ruleset(builtin_pii=False), EngineOptions(reveal=True, pii=False, context_lines=0))
    except Exception:  # not installed, or its rule files failed to load: fall back to the built-in layer
        _ENGINE = None
    return _ENGINE


def scansecret_available() -> bool:
    return _scansecret_engine() is not None


def _evidence(line_text: str, raw: str, shown: str) -> str:
    if raw and raw in line_text:
        line_text = line_text.replace(raw, shown)
    return short(clean(line_text).strip(), 200)


class SecretScanner:
    def __init__(self, reveal: bool = False, use_scansecret: bool = True):
        self.reveal = reveal
        self.use_scansecret = use_scansecret
        self.hits: List[SecretHit] = []
        self.extra_sensitive: List[str] = []
        self._seen: set = set()
        self._by_line: Dict[int, List[str]] = {}
        self.engine_used = "builtin"

    def _show(self, raw: str) -> str:
        if self.reveal:
            return clean(raw)
        if "\n" in raw:
            return f"{clean(raw.splitlines()[0])[:60]} … [{len(raw)} chars]"
        return mask(clean(raw))

    def _add(self, hit: SecretHit) -> None:
        key = (hit.line, hit.raw or hit.shown)
        if key in self._seen:
            return
        if len(self.hits) >= MAX_HITS:
            return
        same_line = self._by_line.setdefault(hit.line, [])
        if hit.raw and len(hit.raw) <= 4096:
            # a value containing (or contained in) a secret already reported on this line is the same secret
            for raw in same_line[:32]:
                if len(raw) >= 4 and (raw in hit.raw or hit.raw in raw):
                    return
        if hit.raw:
            same_line.append(hit.raw)
        # same value on the same line found by two layers: keep the first
        self._seen.add(key)
        self.hits.append(hit)

    def scan_text(self, text: str, filename: str, lines: List[str]) -> None:
        text = text[:MAX_SCAN]
        eng = _scansecret_engine() if self.use_scansecret else None
        if eng is not None:
            try:
                from scansecret_core.detectors.engine import FileCtx as SSCtx

                ctx = SSCtx(host="local", share="codeglass", path=(filename or "stdin.txt").replace("/", "\\").lstrip("\\"),
                            size=len(text))
                for f in eng.scan_text(ctx, text):
                    raw = f.secret or ""
                    lt = lines[f.line - 1] if 0 < f.line <= len(lines) else ""
                    shown = self._show(raw) if raw else ""
                    self._add(SecretHit(rule=f"scansecret.{f.rule_id}", title=f.rule_name, severity=f.severity,
                                        line=f.line, shown=shown, confidence=float(f.confidence), engine="scansecret",
                                        evidence=_evidence(lt, raw, shown), note="; ".join(f.notes[:3]), raw=raw))
                self.engine_used = "scansecret-core"
                return
            except Exception:  # never let the optional engine crash analysis
                self.engine_used = "builtin (scansecret-core failed)"
        for lineno, lt in enumerate(lines, 1):
            if len(lt) > 20000:
                lt = lt[:20000]
            for rid, title, sev, rx in _TOKEN_RULES:
                for m in rx.finditer(lt):
                    raw = m.group(1) if m.re.groups else m.group(0)
                    shown = self._show(raw) if rid != "private-key" else raw
                    self._add(SecretHit(rule=f"builtin.{rid}", title=title, severity=sev, line=lineno, shown=shown,
                                        confidence=0.9, engine="builtin", evidence=_evidence(lt, raw, shown), raw=raw))

    def scan_kv(self, key: str, value: Optional[str], line: int, line_text: str) -> None:
        """A literal assigned to a secret-looking name (from the AST)."""
        if value is None or not _key_is_secret(key):
            return
        v = value.strip()
        if _placeholder(v) or len(v) > 4096 or v.lower() in ENUM_VALUES:
            return
        if " " in v and len(v.split()) > 4:
            return  # prose (labels, error messages)
        if _value_not_secret(key, v):
            return
        shown = self._show(v)
        self._add(SecretHit(rule="ast.hardcoded-credential", title=f"Hardcoded value for '{short(clean(key), 60)}'",
                            severity="high" if len(v) >= 8 else "medium", line=line, shown=shown, confidence=0.75,
                            engine="ast", evidence=_evidence(line_text, v, shown), raw=v))

    def raw_values(self) -> List[str]:
        return [h.raw for h in self.hits if h.raw and len(h.raw) >= 4]
