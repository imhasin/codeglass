"""Rust rule pack."""

from __future__ import annotations

from typing import Optional

from .base import ApiRule, CallView, ImportHint, LanguageRules, MemberRule, ParamSourceRule, prefixed
from .common import COMMON_KV, POSIX

R = ApiRule
M = MemberRule


def _cmd_arg(cv: CallView) -> Optional[dict]:
    if cv.mentions_shell():
        return {"severity": "critical", "note": "the command is a shell (sh -c / cmd /c), so arguments are shell code"}
    return {"severity": "medium", "note": "no shell: input becomes a program argument (argument injection only)"}


def _cmd_new(cv: CallView) -> Optional[dict]:
    if cv.mentions_shell():
        return {"note": "starts a shell"}
    return None


def _danger_certs(cv: CallView) -> Optional[dict]:
    if (cv.arg_text(0) or "").strip() == "true":
        return {"flag": "medium", "flag_title": "TLS certificate verification disabled"}
    return None


def _not_type_parse(cv: CallView) -> Optional[dict]:
    # value.parse::<i32>() converts (sanitizes); Cli::parse() is clap reading argv
    if cv.name.endswith(".parse"):
        segs = cv.name.split(".")
        if len(segs) >= 2 and segs[-2][:1].isupper():
            return {"skip": True}
    return None


API = [
    # --- process execution --------------------------------------------------------------
    R("rs.command-new", ("*.Command.new",), "exec", "prepares an external command", sink="command", sink_args=(0,),
      severity="high", check=_cmd_new),
    R("rs.command-arg", ("*.Command.new.arg", "*.Command.new.args", "Command.arg", "Command.args"), "exec",
      "adds arguments to a command", sink="command", severity="high", check=_cmd_arg),
    R("rs.command-run", ("*.Command.new.output", "*.Command.new.spawn", "*.Command.new.status", "*.Command.new.exec",
                         "Command.output", "Command.spawn", "Command.status"), "exec", "runs the prepared command"),
    R("rs.command-stdio", ("*.Command.new.stdin", "*.Command.new.stdout", "*.Command.new.stderr", "Stdio.from", "Stdio.piped",
                           "*.from_raw_fd", "*.into_raw_fd", "*.as_raw_fd", "*.from_raw_socket"),
      "process", "wires up process standard streams / raw descriptors"),
    R("rs.exit", ("process.exit", "std.process.exit", "nix.unistd.fork", "nix.unistd.dup2", "nix.unistd.execv",
                  "nix.unistd.execve", "nix.unistd.execvp"), "process", "forks / exits / replaces the process"),
    # --- unsafe memory --------------------------------------------------------------------
    R("rs.transmute", ("*.mem.transmute", "transmute", "*.mem.transmute_copy"), "memory",
      "reinterprets the bits of a value as another type"),
    R("rs.ptr", ("*.ptr.copy", "*.ptr.copy_nonoverlapping", "*.ptr.write", "*.ptr.read", "*.ptr.null_mut", "*.slice.from_raw_parts",
                 "*.slice.from_raw_parts_mut", "*.Box.from_raw", "*.Box.into_raw", "*.String.from_raw_parts", "*.as_mut_ptr",
                 "*.CString.from_raw", "*.mem.forget", "*.mem.zeroed", "*.alloc.alloc", "*.alloc.dealloc"),
      "memory", "manipulates raw pointers / memory"),
    R("rs.libloading", ("libloading.Library.new", "*.Library.new", "*.Library.new.get"), "reflection",
      "loads a native library / looks up a symbol"),
    # --- SQL ------------------------------------------------------------------------------
    R("rs.sqlx", ("sqlx.query", "sqlx.query_as", "sqlx.query_scalar", "sqlx.raw_sql", "diesel.sql_query", "sql_query",
                  "sea_orm.Statement.from_string"),
      "sql", "runs a SQL query built at runtime", sink="sql", sink_args=(0,), severity="critical",
      note="the query! / query_as! macros are checked at compile time; the plain functions are not"),
    R("rs.rusqlite", ("*.execute", "*.execute_batch", "*.query_row", "*.prepare", "*.query_map"), "sql", "runs a SQL statement",
      sink="sql", sink_args=(0,), severity="critical", confidence=0.6),
    R("rs.db-connect", ("rusqlite.Connection.open", "Connection.open", "*.PgPool.connect", "*.MySqlPool.connect", "*.SqlitePool.connect",
                        "*.PgPoolOptions.new", "postgres.Client.connect", "mongodb.Client.with_uri_str", "redis.Client.open"),
      "sql", "connects to a database"),
    # --- files ---------------------------------------------------------------------------------
    R("rs.fs-read", ("*.fs.read_to_string", "*.fs.read", "*.fs.read_dir", "*.File.open", "*.fs.metadata", "*.fs.canonicalize",
                     "tokio.fs.read_to_string", "tokio.fs.read", "*.fs.File.open", "File.open"),
      "fs-read", "reads a file / directory", sink="path", sink_args=(0,), severity="high", source="file"),
    R("rs.fs-write", ("*.fs.write", "*.fs.remove_file", "*.fs.remove_dir", "*.fs.remove_dir_all", "*.fs.create_dir",
                      "*.fs.create_dir_all", "*.fs.copy", "*.fs.rename", "*.fs.set_permissions", "*.File.create",
                      "*.OpenOptions.new", "File.create", "*.os.unix.fs.symlink", "tokio.fs.write"),
      "fs-write", "writes / deletes / changes files", sink="path", sink_args=(0,), severity="high"),
    R("rs.path-join", ("*.join",), "fs", "joins paths", confidence=0.3,
      note="Path::join with an absolute second path replaces the base entirely"),
    R("rs.zip", ("zip.ZipArchive.new", "ZipArchive.new", "*.extract", "tar.Archive.new", "*.unpack", "flate2.read.GzDecoder.new"),
      "compression", "reads / extracts archives", confidence=0.6),
    # --- HTTP client / network -------------------------------------------------------------------
    R("rs.reqwest", ("reqwest.get", "reqwest.blocking.get", "ureq.get", "ureq.post", "*.Client.new.get", "*.Client.new.post",
                     "*.Client.new.put", "*.Client.new.delete", "*.Client.new.request", "Client.get", "Client.post",
                     "surf.get", "isahc.get"),
      "http-client", "makes an HTTP request", sink="ssrf", sink_args=(0,), severity="high", source="network"),
    R("rs.http-client", ("reqwest.Client.new", "reqwest.Client.builder", "reqwest.blocking.Client.new", "hyper.Client.new",
                         "*.ClientBuilder.new", "ureq.agent"), "http-client", "creates an HTTP client"),
    R("rs.danger-certs", ("*.danger_accept_invalid_certs", "*.danger_accept_invalid_hostnames"), "network",
      "configures TLS certificate checking", check=_danger_certs),
    R("rs.tcp", ("*.TcpStream.connect", "*.UdpSocket.bind", "*.UdpSocket.connect", "TcpStream.connect", "tokio.net.TcpStream.connect",
                 "*.TcpStream.connect_timeout"), "network", "connects to a remote host", sink="ssrf", sink_args=(0,),
      severity="medium"),
    R("rs.listen", ("*.TcpListener.bind", "TcpListener.bind", "tokio.net.TcpListener.bind", "*.incoming", "*.accept"),
      "network", "listens for connections", confidence=0.8),
    R("rs.stream-read", ("*.read_to_string", "*.read_to_end", "*.read_line", "*.read_exact", "*.read"), "input",
      "reads from a stream", out_args=(0,), confidence=0.4),
    R("rs.dns", ("*.to_socket_addrs", "trust_dns_resolver.*", "hickory_resolver.*", "dns_lookup.lookup_host"), "dns",
      "resolves DNS names", confidence=0.7),
    R("rs.ssh", ("ssh2.Session.new", "*.userauth_password", "*.channel_session", "*.Channel.exec"), "ssh", "uses SSH"),
    # --- web server ------------------------------------------------------------------------------
    R("rs.server", ("HttpServer.new", "actix_web.HttpServer.new", "App.new", "Router.new", "axum.Router.new", "axum.serve",
                    "axum.Server.bind", "rocket.build", "rocket.ignite", "warp.serve", "tide.new", "HttpServer.new.bind",
                    "*.HttpServer.new.bind"),
      "http-server", "creates / starts a web server"),
    R("rs.html-response", ("Html", "axum.response.Html", "*.content_type.body", "HttpResponse.Ok.body", "*.HttpResponse.Ok.body",
                           "HttpResponse.Ok.content_type.body"), "http-server",
      "writes an HTTP response body", sink="xss", sink_args=(0,), severity="medium", confidence=0.7),
    R("rs.redirect", ("Redirect.to", "Redirect.temporary", "Redirect.permanent", "axum.response.Redirect.to"), "redirect",
      "redirects the client", sink="redirect", sink_args=(0,), severity="medium"),
    # --- templates --------------------------------------------------------------------------------
    R("rs.template-str", ("Tera.one_off", "tera.Tera.one_off", "*.render_template", "*.add_raw_template", "*.register_template_string"),
      "template", "renders a template from a string", sink="template", sink_args=(0,), severity="critical"),
    # --- deserialization / encoding -------------------------------------------------------------------
    R("rs.serde", ("serde_json.from_str", "serde_json.from_slice", "serde_json.from_reader", "serde_yaml.from_str", "toml.from_str",
                   "bincode.deserialize", "rmp_serde.from_slice", "ron.from_str"),
      "deserialize", "deserializes structured data into typed values",
      note="serde maps into fixed Rust types, so it is not an object-injection risk like pickle / BinaryFormatter"),
    R("rs.encoding", ("base64.decode", "base64.encode", "*.STANDARD.decode", "*.STANDARD.encode", "*.URL_SAFE.decode",
                      "*.URL_SAFE_NO_PAD.decode", "hex.decode", "hex.encode", "urlencoding.decode", "percent_decode_str"),
      "encoding", "decodes / encodes data"),
    # --- crypto / auth ------------------------------------------------------------------------------------
    R("rs.weak-hash", ("md5.compute", "Md5.new", "md5.Md5.new", "Sha1.new", "sha1.Sha1.new", "sha1_smol.Sha1.new"), "crypto",
      "computes an MD5/SHA-1 digest", flag="low", flag_title="Weak hash algorithm (MD5/SHA-1)"),
    R("rs.hash", ("Sha256.new", "sha2.Sha256.new", "Sha512.new", "Sha256.digest", "Hmac.new_from_slice", "*.Hmac.new_from_slice",
                  "ring.digest.digest", "blake3.hash", "pbkdf2.pbkdf2_hmac"), "crypto", "computes a hash / HMAC"),
    R("rs.cipher", ("Aes256Gcm.new", "Aes128Gcm.new", "*.Aes256Gcm.new", "*.encrypt", "*.decrypt", "ChaCha20Poly1305.new",
                    "openssl.symm.encrypt", "openssl.symm.decrypt", "RsaPrivateKey.new"), "crypto", "encrypts / decrypts data",
      confidence=0.6),
    R("rs.password", ("bcrypt.hash", "bcrypt.verify", "argon2.hash_encoded", "argon2.verify_encoded", "*.Argon2.default",
                      "*.verify_password", "*.hash_password"), "auth", "hashes / verifies passwords"),
    R("rs.jwt", ("jsonwebtoken.encode", "jsonwebtoken.decode", "Validation.new", "*.insecure_disable_signature_validation",
                 "jsonwebtoken.dangerous_insecure_decode", "dangerous_insecure_decode", "*.dangerous_unsafe_decode"),
      "auth", "creates / validates JWTs",
      check=lambda cv: {"flag": "high", "flag_title": "JWT signature validation disabled"}
      if "insecure" in cv.name or "dangerous" in cv.name else None),
    R("rs.random", ("rand.random", "rand.thread_rng", "*.gen_range", "rand.rngs.OsRng", "OsRng", "rand.rng"), "random",
      "generates random numbers"),
    R("rs.constant-time", ("constant_time_eq.constant_time_eq", "constant_time_eq", "*.ct_eq"), "auth",
      "compares secrets in constant time"),
    # --- env / input / host -----------------------------------------------------------------------------
    R("rs.args", ("*.env.args", "*.env.args_os", "args"), "input", "reads command-line arguments", source="argv"),
    R("rs.clap", ("*.Parser.parse", "Cli.parse", "Args.parse", "Opts.parse", "Opt.parse", "Options.parse", "Command.get_matches",
                  "*.get_matches", "*.get_one", "*.value_of", "*.parse_from"), "input",
      "parses command-line options", source="argv", confidence=0.7),
    R("rs.env", ("*.env.var", "*.env.var_os", "*.env.vars", "dotenv.var", "dotenvy.var", "std.env.var"), "env",
      "reads environment variables", source="env"),
    R("rs.setenv", ("*.env.set_var", "*.env.remove_var", "dotenv.dotenv", "dotenvy.dotenv"), "env", "changes / loads environment variables"),
    R("rs.stdin", ("*.io.stdin", "io.stdin.read_line", "stdin", "*.io.stdin.lock", "*.io.stdin.read_to_string",
                   "*.io.stdin.read_line"), "input", "reads standard input", source="stdin", out_args=(0,)),
    R("rs.recon", ("whoami.username", "whoami.hostname", "hostname.get", "sysinfo.System.new", "*.env.current_dir", "*.env.consts.OS",
                   "users.get_current_uid", "nix.unistd.getuid", "nix.unistd.geteuid"), "recon", "reads information about the host / user"),
    R("rs.threads", ("*.thread.spawn", "tokio.spawn", "tokio.task.spawn_blocking", "rayon.spawn", "async_std.task.spawn"),
      "concurrency", "runs work concurrently"),
    R("rs.sleep", ("*.thread.sleep", "tokio.time.sleep", "async_std.task.sleep"), "concurrency", "pauses execution"),
    R("rs.registry", ("winreg.RegKey.predef", "RegKey.predef", "*.open_subkey", "*.create_subkey", "*.set_value", "*.get_value"),
      "registry", "reads / writes the Windows registry", confidence=0.4),
    # --- sanitizers --------------------------------------------------------------------------------------
    R("rs.sanitize", ("*.parse", "html_escape.encode_text", "*.encode_text", "ammonia.clean", "shell_escape.escape",
                      "shlex.quote", "urlencoding.encode", "*.file_name", "*.len", "uuid.Uuid.parse_str"),
      "encoding", "escapes / converts a value", sanitizer=True, confidence=0.5, check=_not_type_parse),
]

API += prefixed(POSIX, "libc", "rs-libc")

MEMBERS = [
    M("rs.unsafe-static", ("*.static_mut",), "memory", "mutable static", confidence=0.3),
]

PARAM_SOURCES = [
    ParamSourceRule(("web::Query", "web::Path", "web::Json", "web::Form", "web::Bytes", "HttpRequest", "Query<", "Path<",
                     "Json<", "Form<", "HeaderMap", "Multipart", "RawQuery", "TypedHeader", "Request<", "CookieJar"),
                    "http", "web framework extractor"),
    ParamSourceRule(("TcpStream",), "network", "network stream"),
]

IMPORTS = [
    ImportHint("std::process", "exec", "process execution"),
    ImportHint("std::net", "network", "TCP/UDP sockets"),
    ImportHint("std::fs", "fs", "filesystem"),
    ImportHint("std::env", "env", "environment / arguments"),
    ImportHint("std::ptr", "memory", "raw pointers"),
    ImportHint("std::mem", "memory", "memory utilities"),
    ImportHint("std::os", "process", "OS-specific extensions (raw fds/handles)"),
    ImportHint("libc", "memory", "libc FFI"),
    ImportHint("nix", "process", "Unix system calls"),
    ImportHint("windows", "process", "Windows API bindings"),
    ImportHint("winapi", "process", "Windows API bindings"),
    ImportHint("windows_sys", "process", "Windows API bindings"),
    ImportHint("libloading", "reflection", "dynamic library loading"),
    ImportHint("tokio", "concurrency", "async runtime"),
    ImportHint("reqwest", "http-client", "HTTP client"),
    ImportHint("ureq", "http-client", "HTTP client"),
    ImportHint("hyper", "http-server", "HTTP client/server"),
    ImportHint("actix_web", "http-server", "actix-web framework"),
    ImportHint("axum", "http-server", "axum framework"),
    ImportHint("rocket", "http-server", "Rocket framework"),
    ImportHint("warp", "http-server", "warp framework"),
    ImportHint("sqlx", "sql", "sqlx database toolkit"),
    ImportHint("diesel", "sql", "Diesel ORM"),
    ImportHint("rusqlite", "sql", "SQLite"),
    ImportHint("serde", "deserialize", "serde serialization"),
    ImportHint("serde_json", "deserialize", "JSON"),
    ImportHint("jsonwebtoken", "auth", "JWT"),
    ImportHint("ring", "crypto", "ring cryptography"),
    ImportHint("aes_gcm", "crypto", "AES-GCM"),
    ImportHint("sha2", "crypto", "SHA-2"),
    ImportHint("md5", "crypto", "MD5"),
    ImportHint("base64", "encoding", "base64"),
    ImportHint("clap", "input", "command-line parsing"),
    ImportHint("ssh2", "ssh", "SSH"),
    ImportHint("tera", "template", "Tera templates"),
    ImportHint("winreg", "registry", "Windows registry"),
]

RULES = LanguageRules(
    language="rust",
    api=API,
    members=MEMBERS,
    kv=list(COMMON_KV),
    param_sources=PARAM_SOURCES,
    imports=IMPORTS,
    receiver_propagators=("push", "push_str", "extend", "extend_from_slice", "insert", "append", "write_all", "write_str"),
    comparators=("*.eq", "*.starts_with", "*.ends_with", "*.contains", "constant_time_eq"),
    route_methods=("route", "resource", "service", "get", "post", "put", "delete", "patch", "at", "mount"),
)
