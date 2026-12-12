"""PHP rule pack: the functions that decide most PHP web bugs (LFI/RFI,
command injection, SQLi, object injection, XXE, uploads, type juggling)."""

from __future__ import annotations

from typing import Optional

from .base import ApiRule, CallView, ImportHint, KVRule, LanguageRules, MemberRule
from .common import COMMON_KV

R = ApiRule
M = MemberRule


def _preg_e(cv: CallView) -> Optional[dict]:
    pat = cv.arg(0)
    if pat is None:
        return {"note": "the pattern is not a constant; a /e modifier in it would evaluate the replacement as PHP (PHP < 7)"}
    p = pat.strip()
    if len(p) >= 2:
        delim = {"(": ")", "{": "}", "[": "]", "<": ">"}.get(p[0], p[0])
        end = p.rfind(delim)
        if end > 0 and "e" in p[end + 1:]:
            return {"flag": "critical", "flag_title": "preg_replace with the /e modifier",
                    "note": "the /e modifier evaluates the replacement string as PHP code (PHP < 7)",
                    "sink": "code", "severity": "critical"}
    return {"sink": None}


def _traversal_filter(cv: CallView) -> Optional[dict]:
    """str_replace('../', '', $x): a single, non-recursive pass is the classic
    bypassable LFI filter (....// -> ../)."""
    needles = " ".join(a for a in [cv.arg(0) or ""] if a) + " " + cv.arg_text(0)
    if "../" in needles or "..\\\\" in needles or "..\\" in needles:
        return {"flag": "medium", "flag_title": "Non-recursive '../' filter (bypassable)",
                "note": "the replacement runs once, so '....//' or '..././' collapses back into '../'; "
                        "it also misses absolute paths, URL-encoding and php:// wrappers"}
    return None


def _strcmp(cv: CallView) -> Optional[dict]:
    return {"note": "strcmp() returns NULL (== 0 under loose comparison) when given an array, e.g. pass[]=x"}


def _file_get_contents_src(cv: CallView) -> Optional[dict]:
    a = (cv.arg(0) or "").lower()
    if a.startswith("php://input"):
        return None
    return {"skip": True}


def _xml_noent(cv: CallView) -> Optional[dict]:
    txt = " ".join(cv.arg_texts)
    if "LIBXML_NOENT" in txt or "LIBXML_DTDLOAD" in txt or "LIBXML_DTDATTR" in txt:
        return {"flag": "high", "flag_title": "XML parsed with external entities enabled (XXE)",
                "note": "LIBXML_NOENT / LIBXML_DTDLOAD substitutes entities, so <!ENTITY x SYSTEM 'file:///etc/passwd'> is read"}
    return None


def _entity_loader(cv: CallView) -> Optional[dict]:
    if (cv.arg(0) or cv.arg_text(0)).lower() in ("false", "0"):
        return {"flag": "high", "flag_title": "External XML entity loading enabled (XXE)"}
    return {"skip": True}


def _extract(cv: CallView) -> Optional[dict]:
    t = cv.arg_text(0)
    flags = " ".join(cv.arg_texts[1:])
    if "EXTR_SKIP" in flags or "EXTR_PREFIX" in flags:
        return None
    if any(g in t for g in ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "$_SERVER")):
        return {"flag": "high", "flag_title": "Request data extracted into variables",
                "note": "extract() over request data lets the client set any variable ($admin=1, $file=...)"}
    return None


def _parse_str(cv: CallView) -> Optional[dict]:
    if len(cv.args) < 2:
        return {"flag": "high", "flag_title": "parse_str() without a result array",
                "note": "with one argument parse_str() creates variables in the current scope (variable overwrite)"}
    return None


def _header(cv: CallView) -> Optional[dict]:
    t = cv.arg_text(0).lower()
    if "location" in t:
        return {"sink": "redirect", "severity": "medium", "note": "Location header built from a variable (open redirect)"}
    return None


def _mail(cv: CallView) -> Optional[dict]:
    if len(cv.arg_texts) >= 5:
        return {"note": "the 5th argument is passed to sendmail's command line (-X/-OQueueDirectory= writes a file)"}
    return None


def _assert(cv: CallView) -> Optional[dict]:
    if cv.arg(0) is not None:
        return {"skip": True}
    return None


def _rand(cv: CallView) -> Optional[dict]:
    return {"flag": "low", "flag_title": "Predictable random number (rand/mt_rand/uniqid)",
            "note": "not cryptographically secure; tokens or reset codes built from it can be predicted or brute-forced"}


def _md5(cv: CallView) -> Optional[dict]:
    return {"flag": "low", "flag_title": "Weak hash algorithm (MD5/SHA-1)",
            "note": "fast unsalted hash; with loose == comparison, '0e…' hashes compare equal (magic hashes)"}


def _move_upload(cv: CallView) -> Optional[dict]:
    return {"note": "the destination name usually comes from $_FILES[...]['name']; check the extension/MIME "
                    "checks before it (double extensions, .phtml/.phar, case, trailing dot, Content-Type is client-set)"}


def _unserialize(cv: CallView) -> Optional[dict]:
    t = " ".join(cv.arg_texts[1:])
    if "allowed_classes" in t and "false" in t.lower():
        return {"severity": "low", "note": "allowed_classes => false: objects are not instantiated"}
    return None


def _fopen_wrapper(cv: CallView) -> Optional[dict]:
    a = (cv.arg(0) or "").lower()
    if a.startswith(("http://", "https://", "ftp://", "php://", "data:", "expect://", "phar://")):
        return {"note": f"uses the {a.split(':', 1)[0]}:// stream wrapper"}
    return None


FILE_READ = ("file_get_contents", "readfile", "file", "fopen", "fpassthru", "show_source", "highlight_file", "php_strip_whitespace",
             "parse_ini_file", "get_meta_tags", "simplexml_load_file", "md5_file", "sha1_file", "hash_file", "getimagesize",
             "exif_read_data", "finfo_file", "mime_content_type", "stat", "lstat", "is_file", "file_exists", "opendir",
             "scandir", "glob", "dir", "readlink", "realpath", "splfileobject", "SplFileObject", "SplFileInfo", "ZipArchive.open",
             "gzopen", "bzopen", "zip_open")
FILE_WRITE = ("file_put_contents", "fwrite", "fputs", "unlink", "rmdir", "mkdir", "rename", "copy", "symlink", "link", "touch",
              "chmod", "chown", "chgrp", "tempnam", "ZipArchive.extractTo", "*.extractTo", "PharData.extractTo")

API = [
    # --- command execution ----------------------------------------------------
    R("php.system", ("system", "passthru", "shell_exec", "exec", "popen", "pcntl_exec", "expect_popen"), "exec",
      "runs an OS command through the shell", sink="command", sink_args=(0,), severity="critical"),
    R("php.proc-open", ("proc_open",), "exec", "starts a process with pipes", sink="command", sink_args=(0,), severity="critical",
      note="a string command goes through /bin/sh; an array (PHP >= 7.4) does not"),
    R("php.mail", ("mail", "mb_send_mail"), "email", "sends an email via sendmail", sink="command", sink_args=(4,),
      severity="high", check=_mail),
    R("php.imap-open", ("imap_open",), "email", "opens an IMAP mailbox (mailbox string can inject -oProxyCommand)",
      sink="command", sink_args=(0,), severity="high"),
    # --- code evaluation --------------------------------------------------------
    R("php.eval", ("eval",), "code-eval", "evaluates a string as PHP code", sink="code", sink_args=(0,), severity="critical"),
    R("php.assert", ("assert",), "code-eval", "assert() with a string argument evaluates it as PHP (PHP < 8)",
      sink="code", sink_args=(0,), severity="critical", check=_assert),
    R("php.create-function", ("create_function",), "code-eval", "builds a function from PHP source text", sink="code",
      severity="critical"),
    R("php.preg-replace", ("preg_replace", "mb_ereg_replace", "preg_filter"), "code-eval",
      "regex search and replace", sink="code", sink_args=(0, 1, 2), severity="critical", check=_preg_e),
    R("php.callback", ("call_user_func", "call_user_func_array", "forward_static_call", "forward_static_call_array",
                       "array_map", "array_filter", "array_walk", "usort", "uasort", "uksort", "register_shutdown_function",
                       "register_tick_function", "iterator_apply", "ob_start", "spl_autoload_register"),
      "reflection", "calls a function chosen by its (string) name", sink="reflection", sink_args=(0,), severity="high",
      note="if the callback name is user-controlled, any function (system, assert, ...) can be called"),
    # --- file inclusion ---------------------------------------------------------
    R("php.include", ("include", "include_once", "require", "require_once"), "file-include",
      "includes and executes another PHP file", sink="path", sink_args=(0,), severity="critical",
      note="local/remote file inclusion: user data here allows ../ traversal, php://filter source disclosure, "
           "log/session poisoning to RCE, and http:// RFI when allow_url_include is on"),
    # --- filesystem -------------------------------------------------------------
    R("php.file-read", FILE_READ, "fs-read", "reads a file or directory", sink="path", sink_args=(0,), severity="high",
      check=_fopen_wrapper, note="paths accept stream wrappers (php://filter, phar://, http://) unless restricted"),
    R("php.file-write", FILE_WRITE, "fs-write", "writes, moves or deletes files", sink="path", sink_args=(0,), severity="high"),
    R("php.file-put-content", ("file_put_contents",), "fs-write", "writes data into a file", sink="file-write", sink_args=(1,),
      severity="high", note="writing request data into a .php file under the web root is a webshell"),
    R("php.move-upload", ("move_uploaded_file",), "upload", "stores an uploaded file", sink="path", sink_args=(1,),
      severity="high", check=_move_upload),
    R("php.php-input", ("file_get_contents",), "http-server", "reads the raw request body (php://input)", source="http",
      check=_file_get_contents_src),
    R("php.headers", ("getallheaders", "apache_request_headers", "http_get_request_body", "filter_input",
                      "filter_input_array"), "http-server", "reads HTTP request data", source="http"),
    # --- SSRF / network ----------------------------------------------------------
    R("php.curl", ("curl_init",), "http-client", "creates a cURL request", sink="ssrf", sink_args=(0,), severity="high"),
    R("php.curl-setopt", ("curl_setopt",), "http-client", "sets a cURL option (CURLOPT_URL = target)", sink="ssrf",
      sink_args=(2,), severity="high",
      check=lambda cv: None if "CURLOPT_URL" in cv.arg_text(1) or "CURLOPT_POSTFIELDS" in cv.arg_text(1) else {"sink": None}),
    R("php.fsock", ("fsockopen", "pfsockopen", "stream_socket_client", "get_headers", "SoapClient"), "network",
      "opens a network connection", sink="ssrf", sink_args=(0,), severity="high"),
    # --- SQL ---------------------------------------------------------------------
    R("php.mysql-query", ("mysql_query", "mysql_unbuffered_query", "mysql_db_query", "sqlite_query", "sqlite_exec",
                          "mssql_query", "sqlsrv_query", "odbc_exec", "ibase_query", "oci_parse", "db2_exec", "maxdb_query"),
      "sql", "executes a SQL statement", sink="sql", sink_args=(0, 1), severity="critical"),
    R("php.mysqli-query", ("mysqli_query", "mysqli_multi_query", "mysqli_real_query", "mysqli_prepare", "pg_query",
                           "pg_send_query", "pg_prepare"),
      "sql", "executes a SQL statement", sink="sql", sink_args=(1,), severity="critical",
      note="the connection is the first argument; the query text is the second"),
    R("php.pg-query-1", ("pg_query", "pg_send_query"), "sql", "executes a SQL statement (default connection)", sink="sql",
      sink_args=(0,), severity="critical", check=lambda cv: None if len(cv.arg_texts) == 1 else {"skip": True}),
    R("php.db-method", ("*.query", "*.exec", "*.multi_query", "*.real_query", "*.prepare", "*.unbuffered_query",
                        "*.querySingle", "*.rawQuery", "*.get_results", "*.get_row", "*.get_var", "*.get_col",
                        "DB.select", "DB.statement", "DB.unprepared", "DB.raw", "*.whereRaw", "*.selectRaw", "*.orderByRaw",
                        "*.havingRaw", "*.fromRaw", "*.createQuery"),
      "sql", "runs a SQL statement on a database object", sink="sql", sink_args=(0,), severity="critical", confidence=0.75,
      note="safe only when the statement is constant and values are bound (prepare + bind/execute with placeholders)"),
    R("php.db-connect", ("mysql_connect", "mysql_pconnect", "mysqli_connect", "mysqli", "PDO", "pg_connect", "sqlite_open",
                         "SQLite3", "sqlsrv_connect", "oci_connect", "mongo", "MongoClient", "MongoDB.Driver.Manager"),
      "sql", "connects to a database"),
    R("php.escape", ("mysql_real_escape_string", "mysqli_real_escape_string", "mysql_escape_string", "*.real_escape_string",
                     "*.quote", "pg_escape_string", "pg_escape_literal", "sqlite_escape_string", "addslashes", "esc_sql"),
      "sql", "escapes a string for SQL", sanitizer=True,
      note="only safe inside a quoted string literal; numeric/ORDER BY/LIMIT contexts and GBK charsets still inject"),
    # --- deserialization / XML ---------------------------------------------------
    R("php.unserialize", ("unserialize", "maybe_unserialize", "igbinary_unserialize", "msgpack_unpack"), "deserialize",
      "deserializes PHP objects", sink="deserialize", sink_args=(0,), severity="critical", check=_unserialize,
      note="attacker-controlled serialized data triggers magic methods (__wakeup/__destruct/__toString): PHP object injection"),
    R("php.yaml-parse", ("yaml_parse", "yaml_parse_file"), "deserialize", "parses YAML (can instantiate PHP objects via !php/object)",
      sink="deserialize", sink_args=(0,), severity="high"),
    R("php.xml-load", ("simplexml_load_string", "*.loadXML", "*.loadHTML", "xml_parse", "*.xml", "XMLReader.open",
                       "*.SimpleXMLElement", "SimpleXMLElement"),
      "xml", "parses XML", sink="xml", sink_args=(0,), severity="high", check=_xml_noent),
    R("php.entity-loader", ("libxml_disable_entity_loader",), "xml", "toggles external entity loading", check=_entity_loader),
    # --- output / headers ---------------------------------------------------------
    R("php.echo", ("echo", "print", "printf", "vprintf", "print_r", "var_dump", "die", "exit", "*.write"), "output",
      "writes output into the HTTP response", sink="xss", severity="medium", confidence=0.8,
      note="unescaped request data in HTML output is reflected XSS"),
    R("php.header", ("header",), "http-server", "sets an HTTP response header", sink="header", sink_args=(0,), severity="low",
      check=_header),
    R("php.setcookie", ("setcookie", "setrawcookie"), "http-server", "sets a cookie"),
    R("php.session", ("session_start", "session_regenerate_id", "session_destroy"), "auth", "manages the PHP session"),
    # --- variable overwrite / dynamic -------------------------------------------
    R("php.extract", ("extract",), "reflection", "creates variables from an array", check=_extract),
    R("php.parse-str", ("parse_str", "mb_parse_str"), "reflection", "parses a query string into variables", check=_parse_str),
    R("php.import-request", ("import_request_variables",), "reflection", "imports request variables as globals",
      flag="high", flag_title="Request variables imported as globals"),
    # --- comparisons / auth / crypto ----------------------------------------------
    R("php.strcmp", ("strcmp", "strcasecmp", "strncmp", "strncasecmp", "strnatcmp", "strnatcasecmp"), "auth",
      "compares two strings", check=_strcmp),
    R("php.password", ("password_verify", "password_hash", "hash_equals", "crypt"), "auth", "hashes or verifies a password"),
    R("php.weak-hash", ("md5", "sha1", "crc32", "str_rot13"), "crypto", "computes a fast hash", check=_md5),
    R("php.hash", ("hash", "hash_hmac"), "crypto", "computes a hash",
      check=lambda cv: _md5(cv) if (cv.arg(0) or "").lower() in ("md5", "sha1", "md4", "crc32") else None),
    R("php.rand", ("rand", "mt_rand", "uniqid", "lcg_value", "mt_srand", "srand", "str_shuffle", "array_rand", "shuffle"),
      "random", "generates a predictable random value", check=_rand),
    R("php.random", ("random_bytes", "random_int", "openssl_random_pseudo_bytes"), "random", "generates cryptographic randomness"),
    R("php.openssl", ("openssl_encrypt", "openssl_decrypt", "mcrypt_encrypt", "mcrypt_decrypt"), "crypto", "encrypts / decrypts data"),
    R("php.jwt", ("JWT.decode", "JWT.encode", "*.JWT.decode"), "auth", "decodes / signs a JWT"),
    # --- encoding (pass-through, explanation only) ----------------------------------
    R("php.encoding", ("base64_decode", "base64_encode", "urldecode", "rawurldecode", "urlencode", "hex2bin", "bin2hex",
                       "gzinflate", "gzuncompress", "gzdecode", "str_rot13", "convert_uudecode", "strrev", "json_decode",
                       "json_encode", "serialize", "pack", "unpack", "chr", "ord", "html_entity_decode",
                       "htmlspecialchars_decode"),
      "encoding", "encodes/decodes data"),
    R("php.traversal-filter", ("str_replace", "str_ireplace", "preg_replace"), "validation", "replaces text in a string",
      check=_traversal_filter),
    # --- sanitizers -------------------------------------------------------------------
    R("php.int", ("intval", "floatval", "boolval", "int_cast", "abs", "ctype_digit", "is_numeric", "filter_var",
                  "settype", "count", "strlen", "sizeof", "is_int"), "validation", "converts / validates a value",
      sanitizer=True),
    R("php.escapeshell", ("escapeshellarg",), "exec", "quotes a value for the shell", sanitizer=True),
    R("php.escapeshellcmd", ("escapeshellcmd",), "exec", "escapes shell metacharacters (does NOT stop argument injection)",
      note="escapeshellcmd() leaves spaces and dashes, so extra options (-o, --output, -exec) can still be injected"),
    R("php.html-escape", ("htmlspecialchars", "htmlentities", "strip_tags", "esc_html", "esc_attr", "esc_url",
                          "esc_textarea", "sanitize_text_field"), "validation",
      "escapes HTML", sanitizer=True,
      note="safe for HTML text/attribute output; still injectable in a JS/URL/unquoted-attribute context, and ENT_QUOTES "
           "is not the default before PHP 8.1 so single-quoted attributes can stay vulnerable"),
    R("php.basename", ("basename",), "validation", "keeps only the last path component", sanitizer=True),
    # --- framework sources --------------------------------------------------------------
    R("php.laravel-input", ("Input.get", "Input.all", "Request.input", "Request.get", "Request.all", "*.request.input",
                            "*.request.get", "*.request.all", "*.request.query", "*.request.post", "*.request.file",
                            "*.request.cookie", "*.request.header", "request", "$request.input", "$request.get",
                            "$request.all", "$request.query", "$request.post", "$request.file", "$request.cookie",
                            "$request.header", "$request.json", "*.getQueryParams", "*.getParsedBody", "*.getUploadedFiles",
                            "*.getCookieParams"),
      "http-server", "reads HTTP request data", source="http", confidence=0.8),
    R("php.wp-ajax", ("add_action", "add_filter", "register_rest_route"), "http-server", "registers a WordPress hook / REST route"),
]

MEMBERS = [
    M("php.superglobal", ("$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "$HTTP_RAW_POST_DATA"), "http-server",
      "HTTP request data", source="http"),
    M("php.server-http", ("$_SERVER.HTTP_USER_AGENT", "$_SERVER.HTTP_REFERER", "$_SERVER.HTTP_X_FORWARDED_FOR",
                          "$_SERVER.HTTP_HOST", "$_SERVER.REQUEST_URI", "$_SERVER.QUERY_STRING", "$_SERVER.PHP_SELF",
                          "$_SERVER.PATH_INFO", "$_SERVER.HTTP_COOKIE", "$_SERVER.HTTP_ACCEPT_LANGUAGE",
                          "$_SERVER.HTTP_CLIENT_IP", "$_SERVER.HTTP_X_REAL_IP", "$_SERVER.HTTP_AUTHORIZATION",
                          "$_SERVER.PHP_AUTH_USER", "$_SERVER.PHP_AUTH_PW", "$_SERVER.CONTENT_TYPE", "$_SERVER.HTTP_ORIGIN"),
      "http-server", "client-controlled request header / URL", source="http"),
    M("php.session", ("$_SESSION",), "auth", "session data"),
    M("php.argv", ("$argv",), "input", "command-line arguments", source="argv"),
    M("php.env", ("$_ENV",), "env", "environment variables", source="env"),
]

KV = list(COMMON_KV) + [
    KVRule("php.display-errors", ("display_errors",), ("1", "on", "true"), "config", "Errors displayed to the client", "low",
           "display_errors leaks paths and query text in error messages"),
]

IMPORTS = [
    ImportHint("Illuminate", "http-server", "Laravel framework"),
    ImportHint("Symfony", "http-server", "Symfony framework"),
    ImportHint("Firebase.JWT", "auth", "JWT library"),
    ImportHint("PDO", "sql", "PDO database layer"),
]

RULES = LanguageRules(
    language="php",
    api=API,
    members=MEMBERS,
    kv=KV,
    imports=IMPORTS,
    receiver_propagators=("append", "push", "add", "set", "bindParam", "bindValue"),
    comparators=("strcmp", "strcasecmp", "hash_equals", "password_verify", "in_array"),
    route_methods=("get", "post", "put", "delete", "patch", "any", "match", "register_rest_route"),
)
