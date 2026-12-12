"""C / C++ rule pack (libc, POSIX, common Windows CRT names, C++ std)."""

from __future__ import annotations

from .base import ApiRule, ImportHint, LanguageRules, MemberRule
from .common import COMMON_KV, POSIX

R = ApiRule

CPP_EXTRA = [
    R("cpp.getline", ("std.getline", "getline"), "input", "reads a line of input", source="stdin", out_args=(1,)),
    R("cpp.ifstream", ("std.ifstream", "ifstream", "std.fstream", "fstream"), "fs-read", "opens a file stream", sink="path",
      sink_args=(0,), severity="medium", source="file"),
    R("cpp.ofstream", ("std.ofstream", "ofstream"), "fs-write", "opens a file for writing", sink="path", sink_args=(0,),
      severity="medium"),
    R("cpp.thread", ("std.thread", "std.async"), "concurrency", "starts a thread / async task"),
    R("cpp.random", ("std.rand", "std.mt19937", "std.default_random_engine", "std.minstd_rand"), "random",
      "uses a non-cryptographic PRNG"),
    R("cpp.filesystem", ("std.filesystem.remove", "std.filesystem.remove_all", "std.filesystem.copy", "std.filesystem.rename",
                         "std.filesystem.create_directories", "std.filesystem.permissions"), "fs-write", "changes files (std::filesystem)"),
    R("cpp.memcpy", ("std.memcpy", "std.copy"), "memory", "copies memory / ranges"),
]

INCLUDES = [
    ImportHint("stdio.h", "input", "standard I/O"),
    ImportHint("stdlib.h", "exec", "general utilities (system, getenv, malloc)"),
    ImportHint("string.h", "memory", "string / memory functions"),
    ImportHint("unistd.h", "process", "POSIX processes, files, user ids"),
    ImportHint("sys/socket.h", "network", "sockets"),
    ImportHint("netinet/in.h", "network", "IP addresses"),
    ImportHint("arpa/inet.h", "network", "address conversion"),
    ImportHint("netdb.h", "dns", "name resolution"),
    ImportHint("sys/mman.h", "memory", "memory mapping"),
    ImportHint("sys/ptrace.h", "process", "process tracing"),
    ImportHint("dlfcn.h", "reflection", "dynamic library loading"),
    ImportHint("pthread.h", "concurrency", "threads"),
    ImportHint("fcntl.h", "fs", "file control"),
    ImportHint("sys/stat.h", "fs", "file metadata"),
    ImportHint("dirent.h", "fs", "directory listing"),
    ImportHint("pwd.h", "recon", "user database"),
    ImportHint("openssl", "crypto", "OpenSSL"),
    ImportHint("windows.h", "process", "Windows API"),
    ImportHint("winsock2.h", "network", "Windows sockets"),
    ImportHint("ws2tcpip.h", "network", "Windows sockets"),
    ImportHint("wininet.h", "http-client", "WinINet HTTP client"),
    ImportHint("winhttp.h", "http-client", "WinHTTP client"),
    ImportHint("iostream", "input", "C++ streams"),
    ImportHint("fstream", "fs", "C++ file streams"),
    ImportHint("filesystem", "fs", "C++ filesystem"),
    ImportHint("thread", "concurrency", "C++ threads"),
    ImportHint("curl/curl.h", "http-client", "libcurl HTTP client"),
]

CURL = [
    R("c.curl", ("curl_easy_init", "curl_easy_setopt", "curl_easy_perform"), "http-client", "makes a request with libcurl"),
]

MEMBERS = [
    MemberRule("cpp.cin", ("std.cin", "cin"), "input", "standard input stream", source="stdin"),
]

RULES = LanguageRules(
    language="c",
    api=list(POSIX) + CPP_EXTRA + CURL,
    members=MEMBERS,
    kv=list(COMMON_KV),
    imports=INCLUDES,
    receiver_propagators=("push_back", "append", "insert", "emplace_back", "assign"),
    comparators=("strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "wcscmp", "_stricmp", "stricmp", "strcmpi",
                 "lstrcmp", "lstrcmpA", "lstrcmpW", "lstrcmpi", "CompareString", "*.compare"),
)
