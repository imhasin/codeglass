"""Catalogues shared between languages: libc/POSIX (C, C++, Rust ``libc``,
Go ``syscall``) and configuration key/value checks that look the same in
every language (TLS verification switches, debug flags, ...)."""

from __future__ import annotations

from typing import List, Optional

from .base import ApiRule, CallView, KVRule

R = ApiRule


def _fmt_literal(idx: int):
    """Format-string functions: flag when the format argument is not a literal."""
    def check(cv: CallView) -> Optional[dict]:
        if idx < len(cv.args) and cv.args[idx] is None and cv.arg_text(idx):
            return {"flag": "medium", "flag_title": "Format string is not a constant",
                    "note": "the format argument is a variable; if it can hold user data this is a format-string bug"}
        return None
    return check


def _scanf_unbounded(fmt_idx: int):
    def check(cv: CallView) -> Optional[dict]:
        f = cv.arg(fmt_idx)
        if f is not None and "%s" in f:
            return {"flag": "medium", "flag_title": "scanf-family %s without a width",
                    "note": "%s reads an unbounded word into a fixed buffer"}
        return None
    return check


def _mem_exec(cv: CallView) -> Optional[dict]:
    if "PROT_EXEC" in " ".join(cv.arg_texts):
        return {"note": "maps memory as executable (PROT_EXEC)"}
    return None


POSIX: List[ApiRule] = [
    # process execution
    R("c.system", ("system", "std.system"), "exec", "runs a command through /bin/sh -c", sink="command", sink_args=(0,), severity="critical"),
    R("c.popen", ("popen", "_popen"), "exec", "runs a command through the shell and opens a pipe to it", sink="command", sink_args=(0,), severity="critical"),
    R("c.exec", ("execl", "execlp", "execle", "execv", "execvp", "execvpe", "execve", "fexecve", "_execl", "_execv", "_execvp"),
      "exec", "replaces the current process with another program", sink="command", severity="high"),
    R("c.spawn", ("posix_spawn", "posix_spawnp", "_spawnl", "_spawnv", "_spawnvp"), "exec", "starts another program", sink="command", severity="high"),
    R("c.wordexp", ("wordexp",), "exec", "performs shell-style word expansion (can run commands)", sink="command", sink_args=(0,), severity="high"),
    R("c.fork", ("fork", "vfork", "clone", "daemon"), "process", "creates a new process"),
    R("c.dup2", ("dup", "dup2", "dup3"), "process", "duplicates / redirects file descriptors"),
    R("c.kill", ("kill", "raise", "signal", "sigaction"), "process", "sends or handles signals"),
    R("c.ptrace", ("ptrace",), "process", "traces / inspects another process (debugger API)"),
    # unsafe string / memory functions (CERT C STR31-C / ARR38-C)
    R("c.gets", ("gets", "_getws"), "input", "reads a line from stdin with NO length limit", source="stdin", out_args=(0,),
      flag="high", flag_title="gets() has no bounds check", note="gets() cannot be used safely; any long line overflows the buffer",
      sink="memory", severity="high"),
    R("c.strcpy", ("strcpy", "wcscpy", "_mbscpy", "lstrcpy", "lstrcpyA", "lstrcpyW", "StrCpy"), "memory",
      "copies a string with no length limit", sink="memory", sink_args=(1,), out_args=(0,), severity="high",
      flag="low", flag_title="Unbounded string copy", note="destination overflows if the source is longer than the buffer"),
    R("c.strcat", ("strcat", "wcscat", "lstrcat", "lstrcatA", "lstrcatW", "StrCat"), "memory",
      "appends a string with no length limit", sink="memory", sink_args=(1,), out_args=(0,), severity="high",
      flag="low", flag_title="Unbounded string concatenation"),
    R("c.strncpy", ("strncpy", "strncat", "wcsncpy", "strlcpy", "strlcat", "stpcpy", "stpncpy"), "memory",
      "copies/appends a string with a length limit", out_args=(0,)),
    R("c.sprintf", ("sprintf", "vsprintf", "swprintf", "wsprintf", "wsprintfA", "wsprintfW"), "memory",
      "formats text into a buffer with no length limit", sink="memory", out_args=(0,), severity="high",
      check=_fmt_literal(1), note="no size argument: long input overflows the destination"),
    R("c.snprintf", ("snprintf", "vsnprintf", "_snprintf"), "memory", "formats text into a buffer (size-limited)",
      out_args=(0,), check=_fmt_literal(2)),
    R("c.memcpy", ("memcpy", "memmove", "bcopy", "CopyMemory", "RtlCopyMemory", "RtlMoveMemory", "MoveMemory"), "memory",
      "copies raw bytes between buffers", sink="memory", sink_args=(2,), out_args=(0,), severity="medium",
      note="dangerous when the length comes from input"),
    R("c.memset", ("memset", "bzero", "explicit_bzero", "SecureZeroMemory"), "memory", "fills a buffer"),
    R("c.alloc", ("malloc", "calloc", "realloc", "alloca", "free", "HeapAlloc", "HeapFree", "LocalAlloc", "GlobalAlloc"),
      "memory", "allocates / frees heap memory"),
    R("c.mmap", ("mmap", "mmap64", "mprotect", "munmap"), "memory", "maps / changes protection of memory pages", check=_mem_exec),
    # format strings
    R("c.printf", ("printf", "vprintf", "wprintf"), "logging", "prints formatted text", sink="format", sink_args=(0,), severity="high",
      check=_fmt_literal(0)),
    R("c.fprintf", ("fprintf", "vfprintf", "dprintf", "fwprintf"), "logging", "prints formatted text to a stream", sink="format",
      sink_args=(1,), severity="high", check=_fmt_literal(1)),
    R("c.syslog", ("syslog",), "logging", "writes to the system log", sink="format", sink_args=(1,), severity="high", check=_fmt_literal(1)),
    # input
    R("c.scanf", ("scanf", "wscanf"), "input", "reads formatted input from stdin", source="stdin", out_args=(1, 2, 3, 4, 5, 6, 7, 8),
      check=_scanf_unbounded(0)),
    R("c.fscanf", ("fscanf", "sscanf"), "input", "parses formatted input", out_args=(2, 3, 4, 5, 6, 7, 8), check=_scanf_unbounded(1)),
    R("c.fgets", ("fgets", "fgetws", "getline", "getdelim"), "input", "reads a line of input", source="stdin", out_args=(0,)),
    R("c.getchar", ("getchar", "fgetc", "getc", "getch", "_getch"), "input", "reads a character of input", source="stdin"),
    R("c.read", ("read", "fread", "pread"), "fs-read", "reads raw bytes from a file descriptor / stream", source="file", out_args=(0, 1)),
    R("c.getenv", ("getenv", "secure_getenv", "_wgetenv", "GetEnvironmentVariable", "GetEnvironmentVariableA", "GetEnvironmentVariableW"),
      "env", "reads an environment variable", source="env"),
    R("c.setenv", ("setenv", "putenv", "unsetenv", "SetEnvironmentVariable", "SetEnvironmentVariableA", "SetEnvironmentVariableW"),
      "env", "modifies the environment"),
    # networking
    R("c.socket", ("socket", "WSASocket", "WSASocketA", "WSASocketW", "WSAStartup"), "network", "creates a network socket"),
    R("c.connect", ("connect", "WSAConnect"), "network", "connects a socket to a remote address"),
    R("c.bind", ("bind", "listen", "accept", "accept4"), "network", "listens for incoming connections"),
    R("c.recv", ("recv", "recvfrom", "recvmsg", "WSARecv"), "network", "receives data from the network", source="network", out_args=(1,)),
    R("c.send", ("send", "sendto", "sendmsg", "WSASend"), "network", "sends data over the network"),
    R("c.resolve", ("gethostbyname", "getaddrinfo", "gethostbyaddr", "getnameinfo"), "dns", "resolves a host name"),
    R("c.inet", ("inet_addr", "inet_pton", "inet_aton", "htons", "htonl", "ntohs", "ntohl"), "network", "converts network addresses / byte order"),
    # filesystem
    R("c.open", ("open", "openat", "fopen", "freopen", "creat", "_wfopen", "fopen_s", "CreateFile", "CreateFileA", "CreateFileW"),
      "fs", "opens a file", sink="path", sink_args=(0,), severity="medium"),
    R("c.write", ("write", "fwrite", "fputs", "fputc", "pwrite", "WriteFile"), "fs-write", "writes data to a file / descriptor"),
    R("c.unlink", ("unlink", "remove", "rmdir", "rename", "truncate", "ftruncate", "DeleteFile", "DeleteFileA", "DeleteFileW"),
      "fs-write", "deletes / renames / truncates files", sink="path", sink_args=(0,), severity="medium"),
    R("c.chmod", ("chmod", "fchmod", "chown", "fchown", "lchown", "umask"), "fs-write", "changes file permissions / ownership"),
    R("c.mkdir", ("mkdir", "opendir", "readdir", "scandir", "nftw", "ftw"), "fs", "creates or lists directories"),
    R("c.stat", ("stat", "lstat", "fstat", "access", "faccessat"), "fs", "checks file metadata / access",
      note="checking access() then opening the file is a TOCTOU race"),
    R("c.link", ("symlink", "link", "readlink", "realpath"), "fs", "works with links / canonical paths"),
    R("c.tmp", ("tmpnam", "tempnam", "mktemp", "_mktemp"), "fs", "creates a predictable temporary file name",
      flag="low", flag_title="Insecure temporary file name", note="race-prone; mkstemp() is the safe alternative"),
    R("c.mkstemp", ("mkstemp", "mkdtemp", "tmpfile"), "fs", "creates a temporary file safely"),
    # identity
    R("c.setuid", ("setuid", "setgid", "seteuid", "setegid", "setreuid", "setregid", "setresuid", "setresgid"),
      "privilege", "changes the process user / group id"),
    R("c.getuid", ("getuid", "geteuid", "getgid", "getegid", "getpwnam", "getpwuid", "getlogin", "getgrnam"), "recon",
      "looks up the current user / group"),
    R("c.chroot", ("chroot", "capset", "prctl"), "privilege", "changes process confinement / capabilities"),
    R("c.uname", ("uname", "gethostname", "sysinfo", "sysconf"), "recon", "reads system information"),
    # dynamic loading
    R("c.dlopen", ("dlopen", "dlsym", "dlclose", "LoadLibrary", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
                   "GetProcAddress", "GetModuleHandle", "GetModuleHandleA", "GetModuleHandleW", "FreeLibrary"),
      "reflection", "loads a shared library / looks up a function by name at runtime", sink="reflection", sink_args=(0,), severity="medium"),
    # randomness / time
    R("c.rand", ("rand", "srand", "random", "srandom", "drand48", "lrand48"), "random", "uses a non-cryptographic PRNG",
      note="predictable; not suitable for tokens, keys or nonces"),
    R("c.sleep", ("sleep", "usleep", "nanosleep", "Sleep", "SleepEx"), "concurrency", "pauses execution"),
    R("c.thread", ("pthread_create", "CreateThread", "_beginthreadex"), "concurrency", "starts a thread"),
    # crypto (OpenSSL & friends)
    R("c.md5", ("MD5", "MD5_Init", "MD5_Update", "MD5_Final", "EVP_md5", "SHA1", "SHA1_Init", "EVP_sha1"), "crypto",
      "computes an MD5/SHA-1 digest", flag="low", flag_title="Weak hash algorithm (MD5/SHA-1)",
      note="collision-broken; unsuitable for passwords or signatures"),
    R("c.sha2", ("SHA256", "SHA512", "SHA256_Init", "EVP_sha256", "EVP_DigestInit_ex", "EVP_DigestUpdate", "EVP_DigestFinal_ex"), "crypto", "computes a SHA-2 digest"),
    R("c.cipher", ("EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "EVP_CipherInit_ex", "AES_set_encrypt_key", "AES_set_decrypt_key",
                   "AES_encrypt", "AES_decrypt", "RAND_bytes"), "crypto", "uses symmetric encryption / CSPRNG"),
    R("c.des", ("DES_set_key", "DES_ecb_encrypt", "EVP_des_cbc", "EVP_des_ecb", "EVP_rc4", "EVP_aes_128_ecb", "EVP_aes_256_ecb"),
      "crypto", "uses a weak cipher or ECB mode", flag="medium", flag_title="Weak cipher / ECB mode"),
    R("c.ssl", ("SSL_connect", "SSL_accept", "SSL_read", "SSL_write", "SSL_CTX_new"), "network", "uses TLS (OpenSSL)"),
    R("c.ssl_noverify", ("SSL_CTX_set_verify", "SSL_set_verify"), "network", "configures TLS peer verification",
      check=lambda cv: {"flag": "medium", "flag_title": "TLS peer verification disabled"} if "SSL_VERIFY_NONE" in " ".join(cv.arg_texts) else None),
    # comparisons (used by the credential-compare detector)
    R("c.strcmp", ("strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "wcscmp", "_stricmp", "stricmp", "strcmpi",
                   "lstrcmp", "lstrcmpA", "lstrcmpW", "lstrcmpi", "CompareString"), "auth", "compares two strings / buffers",
      confidence=0.5),
]

# Key/value settings that mean the same thing everywhere. Values are compared
# lower-cased against the literal text of the value (exact or suffix match).
COMMON_KV: List[KVRule] = [
    KVRule("kv.tls-verify-off", ("verify", "verify_ssl", "ssl_verify", "verify_certs"), ("false",), "network",
           "TLS certificate verification disabled", "medium", "certificate checks are switched off for this connection",
           note="any network attacker can intercept the traffic"),
    KVRule("kv.go-insecure-skip-verify", ("InsecureSkipVerify",), ("true",), "network",
           "TLS certificate verification disabled", "medium", "tls.Config{InsecureSkipVerify: true}"),
    KVRule("kv.node-reject-unauthorized", ("rejectUnauthorized",), ("false",), "network",
           "TLS certificate verification disabled", "medium", "Node https/tls option rejectUnauthorized: false"),
    KVRule("kv.check-hostname", ("check_hostname",), ("false",), "network", "TLS hostname check disabled", "medium",
           "ssl context check_hostname = False"),
    KVRule("kv.cert-none", ("verify_mode", "cert_reqs"), ("cert_none", "ssl.cert_none", "none"), "network",
           "TLS certificate verification disabled", "medium", "verify_mode / cert_reqs set to CERT_NONE"),
    KVRule("kv.jwt-none-alg", ("algorithms", "algorithm", "alg"), ("none", "['none']", '["none"]'), "auth",
           "JWT 'none' algorithm accepted", "high", "tokens without a signature are accepted"),
    KVRule("kv.jwt-no-verify", ("verify_signature", "verify_exp", "verify_aud", "verify_iss"), ("false",), "auth",
           "JWT validation relaxed", "medium", "a JWT check is disabled in the decode options"),
    KVRule("kv.jwt-ignore-exp", ("ignoreExpiration", "ignore_expiration", "ignoreNotBefore"), ("true",), "auth",
           "JWT expiry ignored", "low", "expired tokens are accepted"),
    KVRule("kv.cookie-httponly", ("httpOnly", "httponly", "HttpOnly"), ("false",), "auth", "Cookie readable from JavaScript", "low",
           "httpOnly: false lets page scripts read the cookie"),
    KVRule("kv.cookie-secure", ("secure", "Secure"), ("false",), "auth", "Cookie sent over plain HTTP", "low",
           "secure: false sends the cookie without TLS"),
    KVRule("kv.cors-any", ("origin", "Access-Control-Allow-Origin", "AllowAnyOrigin"), ("'*'", '"*"', "*", "true"), "http-server",
           "CORS allows any origin", "low", "cross-origin requests are allowed from any site"),
    KVRule("kv.electron-node", ("nodeIntegration", "nodeIntegrationInWorker", "nodeIntegrationInSubFrames"), ("true",), "code-eval",
           "Electron nodeIntegration enabled", "high", "page JavaScript gets full Node.js access, so any XSS becomes code execution"),
    KVRule("kv.electron-isolation", ("contextIsolation", "webSecurity", "sandbox"), ("false",), "code-eval",
           "Electron security feature disabled", "medium", "a renderer isolation / web security setting is turned off"),
    KVRule("kv.xxe-resolve", ("resolve_entities", "load_dtd", "XmlResolver", "ProhibitDtd"), ("true", "new xmlurlresolver()", "false"),
           "xml", "XML external entity resolution enabled", "medium", "the XML parser may load external entities (XXE)"),
    KVRule("kv.dtd-parse", ("DtdProcessing",), ("dtdprocessing.parse",), "xml", "DTD processing enabled", "medium",
           "DtdProcessing.Parse allows external entities (XXE)"),
    KVRule("kv.typenamehandling", ("TypeNameHandling",), ("typenamehandling.all", "typenamehandling.auto", "typenamehandling.objects",
                                                         "typenamehandling.arrays"), "deserialize",
           "Json.NET type name handling enabled", "high", "the JSON may choose which .NET type is instantiated (unsafe deserialization)"),
    KVRule("kv.allow-pickle", ("allow_pickle",), ("true",), "deserialize", "Pickle loading allowed", "medium",
           "numpy will unpickle object arrays from the file"),
    KVRule("kv.autoescape-off", ("autoescape",), ("false",), "template", "Template autoescaping disabled", "medium",
           "templates render variables without HTML escaping"),
    KVRule("kv.debug-on", ("debug", "DEBUG"), ("true",), "http-server", "Debug mode enabled", "medium",
           "debug mode is on; debug pages often expose stack traces, settings or an interactive console "
           "(the Flask/Werkzeug debugger allows code execution)"),
]
