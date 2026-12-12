"""String-literal intelligence: URLs, IPs, paths, endpoints, emails,
encoded blobs (base64 / hex / percent / char codes) with bounded decoding,
JWTs, hash shapes, flag-format strings, SQL and shell command text, and
interesting comments.

No regular expression here can backtrack catastrophically: patterns are
anchored character-class runs with bounded repeats, inputs are length-capped
before matching, and the flag finder is a hand-written scanner.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
from typing import Iterable, List, Optional, Sequence, Tuple

from .model import StringFact
from .textsafe import clean, short

MAX_LITERAL = 4096  # longer literals are only checked for the cheap shapes
MAX_DECODE_IN = 64 * 1024
MAX_FACTS = 2000
DECODE_DEPTH = 2

_URL_RE = re.compile(r"\b(?:https?|wss?|ftps?|sftp|file|gopher|dict|ldaps?|smb|redis|mongodb(?:\+srv)?|mysql|postgres(?:ql)?|jdbc:[a-z]{2,12})://[^\s\"'<>`{}|\\^]{1,400}", re.I)
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::(\d{1,5}))?(?![\d.])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}\b")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]{12,}={0,2}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]{12,}={0,2}$")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{16,}$")
_HEX_ESC_RE = re.compile(r"^(?:\\x[0-9a-fA-F]{2}){4,}$")
_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,2000}\.eyJ[A-Za-z0-9_-]{5,8000}\.[A-Za-z0-9_-]{0,1000}")
_UNIX_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._@%+~-]{1,80}){1,24}/?$")
_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._$-]{1,64}\\)[^\x00-\x1f<>\"|?*]{0,300}$")
_ENDPOINT_RE = re.compile(r"^/?(?:api|v\d|graphql|rest|admin|internal|debug|auth|login|logout|oauth|token|upload|download|"
                          r"user|users|account|flag|secret|private|backup|config|console|actuator|swagger|metrics)"
                          r"(?:[/?][A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]{0,200})?$", re.I)
_SQL_RE = re.compile(r"^\s*(?:select\s.{1,2000}?\sfrom\s|insert\s+into\s|update\s+\S{1,80}\s+set\s|delete\s+from\s|"
                     r"create\s+table\s|drop\s+table\s|union\s+select\s)", re.I | re.S)
_CRYPT_RE = re.compile(r"^\$(1|2[abxy]?|5|6|y|argon2(?:id|i|d)|apr1|P|H|pbkdf2(?:-sha\d+)?|scrypt)\$[^\s]{4,200}$")

PRIVATE_NETS = ("10.", "127.", "192.168.", "169.254.", "0.")
SHELL_BINS = ("/bin/sh", "/bin/bash", "bash -", "sh -c", "cmd.exe", "cmd /c", "powershell", "pwsh", "nc ", "ncat ", "netcat ",
              "curl ", "wget ", "chmod ", "chown ", "rm -", "mkfifo", "/dev/tcp/", "python -c", "python3 -c", "perl -e",
              "socat ", "busybox ", "base64 -d", "| sh", "|sh", "| bash", "whoami", "id;", "uname -", "cat /etc/")
SENSITIVE_PATHS = ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/root/", "/.ssh/", "id_rsa", "authorized_keys", "/proc/self",
                   "/var/run/docker.sock", "/etc/hosts", "web.config", "wp-config", ".htpasswd", ".env", "flag", "/tmp/",
                   "/dev/shm", "\\windows\\system32", "sam", "ntds.dit")
COMMENT_WORDS = ("todo", "fixme", "hack", "xxx", "bug", "password", "passwd", "pwd", "secret", "token", "api key", "apikey",
                 "credential", "admin", "debug", "backdoor", "bypass", "flag", "remove", "temporary", "temp ", "hardcoded",
                 "hard-coded", "insecure", "vuln", "deprecated", "do not", "don't", "dont ", "private key", "internal",
                 "staging", "test account", "default password", "username", "login", "/api", "endpoint", "hidden")
_COMMENT_RE = re.compile(r"(?<![a-z])(?:" + "|".join(re.escape(w) for w in COMMENT_WORDS) + r")(?![a-z])")
HASH_LENGTHS = {32: "MD5 / NTLM / MD4 (32 hex)", 40: "SHA-1 (40 hex)", 56: "SHA-224 (56 hex)", 64: "SHA-256 (64 hex)",
                96: "SHA-384 (96 hex)", 128: "SHA-512 (128 hex)"}
CRYPT_IDS = {"1": "md5crypt", "2": "bcrypt", "2a": "bcrypt", "2b": "bcrypt", "2y": "bcrypt", "2x": "bcrypt", "5": "sha256crypt",
             "6": "sha512crypt", "y": "yescrypt", "apr1": "Apache apr1 MD5", "P": "phpass (WordPress)", "H": "phpass (phpBB)",
             "argon2id": "Argon2id", "argon2i": "Argon2i", "argon2d": "Argon2d", "scrypt": "scrypt"}
FLAG_PREFIXES = ("flag", "ctf", "htb", "thm", "picoctf", "ductf", "uiuctf", "csaw", "hitcon", "dctf", "actf", "lactf",
                 "corctf", "tjctf", "sekai", "idek", "irisctf", "bsides", "nahamcon", "flag_", "key")


# ---------------------------------------------------------------------- decoding helpers
def printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    ok = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
    return ok / len(b)


def _as_text(b: bytes) -> Optional[str]:
    if len(b) < 4 or printable_ratio(b) < 0.9:
        return None
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("latin-1")


def try_base64(s: str) -> Optional[str]:
    s = s.strip()
    if len(s) < 12 or len(s) > MAX_DECODE_IN:
        return None
    if not (_B64_RE.match(s) or _B64URL_RE.match(s)):
        return None
    if s.isalpha() or s.isdigit() or s.isalnum() and (s.islower() or s.isupper()):
        return None  # plain words / identifiers look like base64 too
    pad = "=" * (-len(s.rstrip("=")) % 4)
    raw = s.rstrip("=") + pad
    try:
        if "-" in s or "_" in s:
            b = base64.urlsafe_b64decode(raw)
        else:
            b = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _as_text(b)


def try_hex(s: str) -> Optional[str]:
    t = s.strip()
    if _HEX_ESC_RE.match(t):
        t = t.replace("\\x", "")
    elif _HEX_RE.match(t):
        t = t[2:] if t.lower().startswith("0x") else t
    else:
        return None
    if len(t) % 2 or len(t) > MAX_DECODE_IN:
        return None
    try:
        return _as_text(bytes.fromhex(t))
    except ValueError:
        return None


def try_percent(s: str) -> Optional[str]:
    if len(s) > MAX_DECODE_IN or not _PCT_RE.search(s):
        return None
    out = urllib.parse.unquote(s)
    return out if out != s else None


def decode_charcodes(nums: Sequence[str]) -> Optional[str]:
    """``String.fromCharCode(102, 108, 97, 103)`` / ``chr`` lists."""
    vals = []
    for n in nums[:4096]:
        n = n.strip()
        try:
            v = int(n, 16) if n.lower().startswith("0x") else int(n)
        except ValueError:
            return None
        if not 0 <= v <= 0x10FFFF:
            return None
        vals.append(v)
    if len(vals) < 2:
        return None
    try:
        s = "".join(chr(v) for v in vals)
    except ValueError:
        return None
    return s


def decode_jwt(token: str) -> Optional[dict]:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    out = {}
    for name, seg in (("header", parts[0]), ("payload", parts[1])):
        if len(seg) > MAX_DECODE_IN:
            return None
        try:
            b = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
            out[name] = json.loads(b.decode("utf-8", "replace"))
        except (ValueError, binascii.Error, RecursionError):
            return None
    out["signed"] = len(parts) > 2 and bool(parts[2])
    return out


def identify_hash(s: str) -> Optional[str]:
    t = s.strip()
    m = _CRYPT_RE.match(t) if len(t) <= 260 else None
    if m:
        return f"{CRYPT_IDS.get(m.group(1), m.group(1))} crypt hash"
    if 32 <= len(t) <= 128 and all(c in "0123456789abcdefABCDEF" for c in t) and len(t) in HASH_LENGTHS:
        if t.isdigit():
            return None
        return HASH_LENGTHS[len(t)]
    return None


def find_flags(s: str) -> List[str]:
    """``prefix{...}`` strings with a CTF-style prefix (linear scan, no regex)."""
    out: List[str] = []
    n = len(s)
    i = s.find("{")
    while i != -1 and len(out) < 20:
        j = i - 1
        while j >= 0 and i - j <= 24 and (s[j].isalnum() or s[j] in "_-"):
            j -= 1
        prefix = s[j + 1:i]
        if prefix and prefix.lower().rstrip("_-") in FLAG_PREFIXES or prefix.lower().endswith("ctf"):
            k = s.find("}", i + 1, min(n, i + 202))
            if k != -1:
                body = s[i + 1:k]
                if body and "{" not in body and "\n" not in body:
                    out.append(s[j + 1:k + 1])
        i = s.find("{", i + 1)
    return out


def decode_layers(s: str, depth: int = DECODE_DEPTH) -> List[Tuple[str, str]]:
    """Peel up to ``depth`` encoding layers: [(encoding, decoded), ...]."""
    out: List[Tuple[str, str]] = []
    cur = s
    for _ in range(depth):
        dec = None
        for name, fn in (("base64", try_base64), ("hex", try_hex), ("percent-encoding", try_percent)):
            dec = fn(cur)
            if dec is not None and dec != cur:
                out.append((name, dec))
                cur = dec
                break
        if dec is None:
            break
    return out


# ---------------------------------------------------------------------- classification
class StringCollector:
    def __init__(self, max_facts: int = MAX_FACTS):
        self.facts: List[StringFact] = []
        self._seen = set()
        self.max_facts = max_facts

    def add(self, kind: str, value: str, line: int, note: str = "") -> None:
        if len(self.facts) >= self.max_facts:
            return
        v = short(clean(value), 300)
        key = (kind, v, line)
        if key in self._seen:
            return
        self._seen.add(key)
        self.facts.append(StringFact(kind=kind, value=v, line=line, note=short(clean(note), 400)))

    def literal(self, value: str, line: int) -> None:
        """Classify one string literal."""
        if not value:
            return
        s = value if len(value) <= MAX_LITERAL else value[:MAX_LITERAL]
        st = s.strip()
        for m in _URL_RE.finditer(s):
            u = m.group(0).rstrip(".,;:)]")
            self.add("url", u, line, _url_note(u))
            self._query_values(u, line)
        if "?" in s and "=" in s and not s.lstrip().lower().startswith(("http", "ws", "ftp")):
            self._query_values(s, line)
        for m in _IPV4_RE.finditer(s):
            octs = m.groups()[:4]
            if all(0 <= int(o) <= 255 for o in octs) and not all(o == "0" for o in octs):
                ip = m.group(0)
                if st.count(".") == 3 or ":" in ip or len(st) > len(ip):
                    self.add("ip", ip, line, "private/loopback address" if ip.startswith(PRIVATE_NETS) or
                             ip.startswith("172.") and 16 <= int(octs[1]) <= 31 else "")
        if "@" in s:
            # userinfo of a credentialed URL (scheme://user:pass@host) also looks like an email
            # address; it is reported (masked) as a URL, so don't repeat the password here.
            cred_spans = [m.span() for m in _URL_RE.finditer(s) if _has_url_password(m.group(0))]
            for m in _EMAIL_RE.finditer(s):
                if any(a <= m.start() < b for a, b in cred_spans):
                    continue
                self.add("email", m.group(0), line)
        if "eyJ" in s:
            for m in _JWT_RE.finditer(s):
                tok = m.group(0)
                info = decode_jwt(tok)
                if info is not None:
                    alg = info.get("header", {}).get("alg") if isinstance(info.get("header"), dict) else None
                    note = f"JWT alg={alg}; payload={short(json.dumps(info.get('payload'), default=str), 200)}"
                    if str(alg).lower() == "none" or not info.get("signed"):
                        note += " (unsigned)"
                    self.add("jwt", tok, line, note)
        for fl in find_flags(s):
            self.add("flag", fl, line, "matches a CTF flag format")
        if len(st) <= 400 and "\n" not in st:
            if "/" in st and _ENDPOINT_RE.match(st):
                self.add("endpoint", st, line)
            elif _UNIX_PATH_RE.match(st) and st.count("/") >= 2 or _WIN_PATH_RE.match(st):
                low = st.lower()
                note = "sensitive location" if any(p in low for p in SENSITIVE_PATHS) else ""
                self.add("path", st, line, note)
        h = identify_hash(st) if len(st) <= 260 else None
        if h:
            self.add("hash", st, line, h)
        elif len(st) >= 12:
            layers = decode_layers(st)
            if layers:
                enc = " → ".join(e for e, _ in layers)
                final = layers[-1][1]
                self.add("encoded", st, line, f"{enc} decodes to: {short(clean(final), 240)}")
                for fl in find_flags(final):
                    self.add("flag", fl, line, f"found inside {enc}-encoded string")
                for m in _URL_RE.finditer(final[:MAX_LITERAL]):
                    self.add("url", m.group(0), line, f"inside {enc}-encoded string")
        if len(st) >= 10 and _SQL_RE.match(st[:2100]):
            self.add("sql", st, line)
        low = st.lower()
        if len(st) >= 4 and any(b in low for b in SHELL_BINS):
            self.add("command", st, line, "shell command text")

    def _query_values(self, u: str, line: int) -> None:
        """Decode encoded-looking query-string values (``?token=ZmxhZ3t9``)."""
        q = u.split("?", 1)[1] if "?" in u else ""
        for part in q.split("&")[:50]:
            if "=" not in part:
                continue
            val = urllib.parse.unquote(part.split("=", 1)[1])
            if len(val) >= 12:
                layers = decode_layers(val)
                if layers:
                    self.add("encoded", val, line, f"query value {' → '.join(e for e, _ in layers)} decodes to: "
                                                   f"{short(clean(layers[-1][1]), 200)}")
                    for fl in find_flags(layers[-1][1]):
                        self.add("flag", fl, line, "inside an encoded query value")

    def comment(self, text: str, line: int) -> None:
        body = text.strip()
        for pre in ("<!--", "-->", "/*", "*/"):
            body = body.replace(pre, " ")
        body = body.strip().lstrip("/#*!-;").strip()
        if not body:
            return
        low = body.lower()
        hits = [m.group(0).strip() for m in _COMMENT_RE.finditer(low[:4000])]
        if hits:
            self.add("comment", body, line, "mentions " + ", ".join(dict.fromkeys(hits[:4])))
        for fl in find_flags(body):
            self.add("flag", fl, line, "inside a comment")
        if len(body) < 2000:
            for tok in _tokens(body):
                layers = decode_layers(tok)
                if layers:
                    self.add("encoded", tok, line, f"{layers[-1][0]} in comment decodes to: "
                                                   f"{short(clean(layers[-1][1]), 200)}")
                    for fl in find_flags(layers[-1][1]):
                        self.add("flag", fl, line, "inside an encoded string in a comment")


def _tokens(text: str) -> List[str]:
    """Candidate encoded tokens in free text: split on characters that cannot
    appear in base64/hex, then on '=' that is not trailing padding."""
    out: List[str] = []
    cur: List[str] = []
    for ch in text + " ":
        if ch.isalnum() or ch in "+/=_-":
            cur.append(ch)
            continue
        if len(cur) >= 16:
            tok = "".join(cur)
            core = tok.rstrip("=")
            parts = core.split("=") if "=" in core else [tok]
            for p in parts:
                p = p.strip("/")
                if len(p) >= 16:
                    out.append(p)
        cur = []
        if len(out) >= 50:
            break
    return out


def _has_url_password(u: str) -> bool:
    """True for scheme://user:pass@host URLs."""
    authority = u.split("//", 1)[1].split("/", 1)[0] if "//" in u else ""
    return "@" in authority and ":" in authority.rsplit("@", 1)[0]


def _url_note(u: str) -> str:
    low = u.lower()
    notes = []
    try:
        p = urllib.parse.urlsplit(u)
        host = p.hostname or ""
    except ValueError:
        host = ""
    if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or host.startswith(PRIVATE_NETS) or \
            host.endswith((".local", ".internal", ".lan", ".corp", ".htb", ".thm")):
        notes.append("internal host")
    if host == "169.254.169.254" or "metadata.google.internal" in low:
        notes.append("cloud metadata endpoint")
    if low.startswith(("file:", "gopher:", "dict:")):
        notes.append("non-HTTP scheme")
    if "@" in (u.split("//", 1)[1].split("/", 1)[0] if "//" in u else ""):
        notes.append("credentials in URL")
    if any(k in low for k in ("token=", "key=", "apikey=", "password=", "secret=", "sig=")):
        notes.append("secret-looking query parameter")
    return ", ".join(notes)


def scan_text_lexically(text: str, coll: StringCollector, max_literals: int = 20000) -> None:
    """Fallback when there is no usable syntax tree: pull quoted strings out
    of each line with a linear scanner and classify them."""
    count = 0
    for lineno, line in enumerate(text.split("\n"), 1):
        if len(line) > 20000:
            line = line[:20000]
        i = 0
        n = len(line)
        while i < n and count < max_literals:
            c = line[i]
            if c in "\"'`":
                j = i + 1
                while j < n and line[j] != c:
                    j += 2 if line[j] == "\\" else 1
                coll.literal(line[i + 1:min(j, n)], lineno)
                count += 1
                i = j + 1
            else:
                i += 1
        # URLs outside quotes (comments, markup)
        if "://" in line:
            for m in _URL_RE.finditer(line[:MAX_LITERAL]):
                coll.add("url", m.group(0).rstrip(".,;:)]\"'"), lineno, _url_note(m.group(0)))


DECODER_CALLS = {
    # name tail -> encoding
    "atob": "base64", "b64decode": "base64", "urlsafe_b64decode": "base64", "standard_b64decode": "base64",
    "decodebytes": "base64", "FromBase64String": "base64", "DecodeString": "base64", "unhexlify": "hex", "a2b_hex": "hex",
    "fromhex": "hex", "unquote": "percent-encoding", "unquote_plus": "percent-encoding", "decodeURIComponent": "percent-encoding",
    "decodeURI": "percent-encoding", "unescape": "percent-encoding", "UrlDecode": "percent-encoding",
    "QueryUnescape": "percent-encoding", "PathUnescape": "percent-encoding", "fromCharCode": "charcodes",
    "fromCodePoint": "charcodes",
}


def decode_call(name: str, args: Sequence[Optional[str]], arg_texts: Sequence[str]) -> Optional[Tuple[str, str]]:
    """Statically evaluate a decoder call with literal arguments:
    ``atob("ZmxhZ3t9")`` -> ("base64", "flag{}")."""
    tail = name.split(".")[-1]
    enc = DECODER_CALLS.get(tail)
    if enc is None:
        # Buffer.from("...", "base64"/"hex")
        if tail == "from" and name.endswith("Buffer.from") and len(args) >= 2 and args[0] is not None and args[1] in ("base64", "hex", "base64url"):
            enc = "hex" if args[1] == "hex" else "base64"
        else:
            return None
    if enc == "charcodes":
        nums = [a if a is not None else t for a, t in zip(args, arg_texts)]
        if len(nums) == 1 and nums[0].startswith("..."):
            return None
        dec = decode_charcodes(nums)
        return (enc, dec) if dec else None
    if not args or args[0] is None:
        return None
    v = args[0]
    if enc == "base64":
        pad = "=" * (-len(v.rstrip("=")) % 4)
        try:
            b = base64.b64decode(v.rstrip("=") + pad, altchars=b"-_" if ("-" in v or "_" in v) else None)
        except (binascii.Error, ValueError):
            return None
        txt = _as_text(b)
        return (enc, txt if txt is not None else f"<{len(b)} bytes of binary data>")
    if enc == "hex":
        dec = try_hex(v) if len(v) >= 16 else None
        if dec is None:
            try:
                b = bytes.fromhex(v)
                dec = _as_text(b) or f"<{len(b)} bytes of binary data>"
            except ValueError:
                return None
        return (enc, dec)
    if enc == "percent-encoding":
        out = urllib.parse.unquote(v[:MAX_DECODE_IN])
        return (enc, out) if out != v else None
    return None
