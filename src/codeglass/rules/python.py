"""Python rule pack."""

from __future__ import annotations

from typing import Optional

from .base import ApiRule, CallView, ImportHint, KVRule, LanguageRules, MemberRule, ParamSourceRule
from .common import COMMON_KV

R = ApiRule
M = MemberRule


def _subprocess(cv: CallView) -> Optional[dict]:
    if cv.kw_is("shell", "True", "true", "1"):
        return {"severity": "critical", "note": "shell=True: the command string is interpreted by /bin/sh"}
    if cv.mentions_shell():
        return {"severity": "critical", "note": "explicitly runs a shell (sh -c / cmd /c)"}
    return {"severity": "high", "note": "argument list without a shell: input controls the program or its arguments"}


def _yaml_load(cv: CallView) -> Optional[dict]:
    loader = (cv.kw_texts.get("Loader") or cv.arg_text(1) or "").strip()
    if "SafeLoader" in loader or "CSafeLoader" in loader or "BaseLoader" in loader:
        return {"skip": True}
    return {"flag": "high", "flag_title": "yaml.load without SafeLoader",
            "note": "the default/unsafe loaders can construct arbitrary Python objects"}


def _flask_debug(cv: CallView) -> Optional[dict]:
    if cv.kw_is("debug", "True", "true", "1"):
        return {"note": "debug=True: the Werkzeug debugger is enabled"}
    return None


def _jwt_decode(cv: CallView) -> Optional[dict]:
    opts = cv.kw_texts.get("options", "") + cv.kw_texts.get("verify", "")
    if "False" in opts or "false" in opts:
        return {"flag": "high", "flag_title": "JWT decoded without signature verification"}
    return None


def _hash_weak(cv: CallView) -> Optional[dict]:
    a = (cv.arg(0) or "").lower()
    if cv.name.endswith(".new") and a not in ("md5", "sha1", "md4"):
        return {"skip": True}
    return None


def _aes_mode(cv: CallView) -> Optional[dict]:
    if "MODE_ECB" in " ".join(cv.arg_texts):
        return {"flag": "medium", "flag_title": "Block cipher in ECB mode", "note": "ECB leaks plaintext patterns"}
    return None


SHELL_RUNNERS = ("subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen")

API = [
    # --- process execution -----------------------------------------------------
    R("py.os-system", ("os.system", "posix.system", "nt.system"), "exec", "runs a command through the system shell",
      sink="command", sink_args=(0,), severity="critical"),
    R("py.os-popen", ("os.popen", "os.popen2", "os.popen3", "os.popen4", "commands.getoutput", "commands.getstatusoutput",
                      "subprocess.getoutput", "subprocess.getstatusoutput"),
      "exec", "runs a command through the shell and captures its output", sink="command", sink_args=(0,), severity="critical"),
    R("py.subprocess", SHELL_RUNNERS, "exec", "starts a child process", sink="command", sink_args=(0,),
      sink_kwargs=("args", "executable"), severity="high", check=_subprocess),
    R("py.os-exec", ("os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execv", "os.execve", "os.execvp", "os.execvpe",
                     "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnv", "os.spawnve", "os.spawnvp", "os.posix_spawn",
                     "os.posix_spawnp", "os.startfile"),
      "exec", "replaces the process with / spawns another program", sink="command", severity="high"),
    R("py.asyncio-shell", ("asyncio.create_subprocess_shell",), "exec", "runs a shell command asynchronously",
      sink="command", sink_args=(0,), severity="critical"),
    R("py.asyncio-exec", ("asyncio.create_subprocess_exec",), "exec", "starts a child process asynchronously", sink="command", severity="high"),
    R("py.pty-spawn", ("pty.spawn",), "exec", "runs a program attached to a pseudo-terminal", sink="command", severity="high"),
    R("py.pexpect", ("pexpect.spawn", "pexpect.run", "pexpect.popen_spawn.PopenSpawn"), "exec", "drives an interactive program",
      sink="command", sink_args=(0,), severity="high"),
    R("py.ssh-exec", ("*.exec_command",), "ssh", "runs a command on a remote host over SSH", sink="command", sink_args=(0,),
      severity="high", confidence=0.8),
    R("py.paramiko", ("paramiko.SSHClient", "paramiko.Transport", "paramiko.SFTPClient.from_transport", "*.SSHClient.connect"),
      "ssh", "opens an SSH session"),
    R("py.ssh-autoadd", ("*.set_missing_host_key_policy",), "ssh", "sets the SSH host-key policy",
      check=lambda cv: {"flag": "low", "flag_title": "SSH host key not verified"} if "AutoAddPolicy" in cv.arg_text(0)
      or "WarningPolicy" in cv.arg_text(0) else None),
    # --- dynamic code ---------------------------------------------------------
    R("py.eval", ("eval", "builtins.eval"), "code-eval", "evaluates a string as a Python expression", sink="code", sink_args=(0,),
      severity="critical"),
    R("py.exec", ("exec", "builtins.exec", "execfile"), "code-eval", "executes a string as Python code", sink="code", sink_args=(0,),
      severity="critical"),
    R("py.compile", ("compile", "builtins.compile"), "code-eval", "compiles source text into a code object", sink="code",
      sink_args=(0,), severity="high"),
    R("py.import-dyn", ("__import__", "importlib.import_module", "importlib.__import__", "imp.load_source", "runpy.run_path",
                        "runpy.run_module"), "reflection", "imports a module chosen at runtime", sink="reflection", sink_args=(0,),
      severity="high"),
    R("py.getattr", ("getattr", "setattr", "delattr"), "reflection", "accesses an attribute by name",
      check=lambda cv: {"skip": True} if cv.arg(1) is not None else None, confidence=0.6),
    R("py.code-console", ("code.InteractiveConsole", "code.interact"), "code-eval", "opens an interactive Python console"),
    # --- templates -------------------------------------------------------------
    R("py.render-string", ("flask.render_template_string", "render_template_string", "jinja2.Template", "*.from_string",
                           "mako.template.Template", "django.template.Template", "tornado.template.Template"),
      "template", "renders a template from a string", sink="template", sink_args=(0,), severity="critical",
      note="if user data becomes part of the template source this is server-side template injection"),
    R("py.render-template", ("flask.render_template", "render_template", "django.shortcuts.render", "render"), "template",
      "renders a template file", confidence=0.7),
    R("py.mark-safe", ("markupsafe.Markup", "flask.Markup", "Markup", "django.utils.safestring.mark_safe", "mark_safe",
                       "format_html"), "template", "marks a string as safe HTML (skips escaping)", sink="xss", sink_args=(0,), severity="high"),
    # --- SQL / NoSQL -------------------------------------------------------------
    R("py.sql-execute", ("*.execute", "*.executemany", "*.executescript", "*.mogrify"), "sql", "executes a SQL statement",
      sink="sql", sink_args=(0,), severity="critical", confidence=0.75,
      note="safe when the query is constant and values go in the separate parameters argument"),
    R("py.sql-raw", ("*.objects.raw", "*.raw", "*.extra", "sqlalchemy.text", "text", "*.from_statement"), "sql",
      "runs raw SQL through an ORM", sink="sql", sink_args=(0,), severity="critical", confidence=0.6),
    R("py.sql-connect", ("sqlite3.connect", "pymysql.connect", "MySQLdb.connect", "mysql.connector.connect", "psycopg2.connect",
                         "psycopg.connect", "cx_Oracle.connect", "pyodbc.connect", "sqlalchemy.create_engine", "create_engine"),
      "sql", "connects to a database"),
    R("py.mongo", ("pymongo.MongoClient", "MongoClient", "*.find_one", "*.find_one_and_update", "*.find_one_and_delete",
                   "*.update_one", "*.update_many", "*.delete_one", "*.delete_many", "*.aggregate"),
      "nosql", "queries a MongoDB-style database", sink="nosql", sink_args=(0,), severity="high", confidence=0.6,
      note="a query document built from parsed JSON can carry operators such as $ne / $where"),
    # --- deserialization ----------------------------------------------------------
    R("py.pickle", ("pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "_pickle.loads", "pickle.Unpickler",
                    "dill.load", "dill.loads", "joblib.load", "pandas.read_pickle", "torch.load", "shelve.open", "jsonpickle.decode"),
      "deserialize", "deserializes a pickle (can construct arbitrary objects and run code)", sink="deserialize", sink_args=(0,),
      severity="critical", flag="medium", flag_title="Pickle deserialization",
      note="unpickling attacker-controlled bytes executes code"),
    R("py.marshal", ("marshal.load", "marshal.loads"), "deserialize", "loads marshalled Python code objects", sink="deserialize",
      sink_args=(0,), severity="high"),
    R("py.yaml-load", ("yaml.load", "yaml.load_all"), "deserialize", "parses YAML", sink="deserialize", sink_args=(0,),
      severity="critical", check=_yaml_load),
    R("py.yaml-unsafe", ("yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all"), "deserialize",
      "parses YAML with an object-constructing loader", sink="deserialize", sink_args=(0,), severity="critical",
      flag="high", flag_title="Unsafe YAML loader"),
    R("py.yaml-safe", ("yaml.safe_load", "yaml.safe_load_all"), "deserialize", "parses YAML safely (plain data only)"),
    R("py.json", ("json.loads", "json.load", "ujson.loads", "orjson.loads", "simplejson.loads"), "encoding", "parses JSON"),
    R("py.numpy-load", ("numpy.load", "np.load"), "deserialize", "loads a NumPy file"),
    # --- XML / LDAP / regex ------------------------------------------------------
    R("py.lxml", ("lxml.etree.parse", "lxml.etree.fromstring", "lxml.etree.XML", "lxml.etree.XMLParser", "etree.parse",
                  "etree.fromstring", "etree.XMLParser"), "xml", "parses XML with lxml", sink="xml", sink_args=(0,), severity="medium",
      note="lxml resolves entities unless resolve_entities=False"),
    R("py.stdlib-xml", ("xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring", "ElementTree.parse", "ElementTree.fromstring",
                        "ET.parse", "ET.fromstring", "xml.dom.minidom.parse", "xml.dom.minidom.parseString", "minidom.parseString",
                        "xml.sax.parse", "xml.sax.parseString"), "xml", "parses XML with the standard library"),
    R("py.defusedxml", ("defusedxml.*",), "xml", "parses XML with defusedxml (hardened parser)"),
    R("py.xpath", ("*.xpath",), "xml", "runs an XPath query", sink="xpath", sink_args=(0,), severity="high", confidence=0.7),
    R("py.ldap", ("ldap.initialize", "ldap3.Connection", "ldap3.Server", "*.search_s", "*.search_st", "*.search_ext_s",
                  "ldap3.Connection.search"), "ldap", "queries an LDAP directory", sink="ldap", sink_args=(2,), severity="high",
      check=lambda cv: {"sink": None} if cv.name.endswith(("initialize", "Connection", "Server")) else None),
    R("py.regex", ("re.compile", "re.match", "re.search", "re.fullmatch", "re.findall", "re.finditer", "re.sub", "re.split"),
      "regex", "uses a regular expression", sink="regex", sink_args=(0,), severity="low"),
    # --- files -----------------------------------------------------------------
    R("py.open", ("open", "io.open", "codecs.open", "builtins.open"), "fs", "opens a file", sink="path", sink_args=(0,),
      sink_kwargs=("file",), severity="high", source="file"),
    R("py.pathlib", ("pathlib.Path", "Path", "*.read_text", "*.read_bytes"), "fs-read", "reads a file through pathlib",
      sink="path", sink_args=(0,), severity="high", confidence=0.7),
    R("py.pathlib-write", ("*.write_text", "*.write_bytes"), "fs-write", "writes a file through pathlib"),
    R("py.fs-delete", ("os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree", "os.rename", "os.replace",
                       "shutil.move"), "fs-write", "deletes / moves files", sink="path", sink_args=(0,), severity="high"),
    R("py.fs-copy", ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree"), "fs-write", "copies files",
      sink="path", sink_args=(0, 1), severity="medium"),
    R("py.fs-perm", ("os.chmod", "os.chown", "os.lchown", "os.umask", "shutil.chown"), "fs-write", "changes file permissions / ownership"),
    R("py.fs-mkdir", ("os.mkdir", "os.makedirs"), "fs-write", "creates directories"),
    R("py.fs-list", ("os.listdir", "os.scandir", "os.walk", "glob.glob", "glob.iglob", "os.path.exists", "os.path.isfile",
                     "os.stat", "os.access"), "fs", "inspects / lists the filesystem"),
    R("py.fs-link", ("os.symlink", "os.link", "os.readlink"), "fs", "works with links"),
    R("py.tempfile", ("tempfile.mktemp",), "fs", "creates a predictable temporary file name", flag="low",
      flag_title="Insecure temporary file name"),
    R("py.send-file", ("flask.send_file", "send_file", "flask.send_from_directory", "send_from_directory", "django.http.FileResponse",
                       "FileResponse", "starlette.responses.FileResponse"),
      "fs-read", "sends a file to the HTTP client", sink="path", sink_args=(0,), severity="high",
      note="a user-controlled path here means arbitrary file read"),
    R("py.archive", ("tarfile.open", "zipfile.ZipFile", "shutil.unpack_archive", "shutil.make_archive", "gzip.open", "zlib.decompress",
                     "bz2.decompress", "lzma.decompress"), "compression", "reads or writes an archive / compressed data"),
    R("py.extractall", ("*.extractall", "*.extract"), "compression", "extracts archive members to disk", confidence=0.7,
      flag="low", flag_title="Archive extraction without path checks",
      note="member names like ../../x escape the target directory (zip-slip) unless filtered"),
    # --- HTTP client / network -------------------------------------------------------
    R("py.requests", ("requests.get", "requests.post", "requests.put", "requests.delete", "requests.patch", "requests.head",
                      "requests.options", "requests.Session.get", "requests.Session.post", "requests.Session.put",
                      "requests.Session.delete", "httpx.get", "httpx.post", "httpx.put", "httpx.delete",
                      "httpx.Client.get", "httpx.Client.post", "httpx.AsyncClient.get", "httpx.AsyncClient.post",
                      "aiohttp.ClientSession.get", "aiohttp.ClientSession.post", "urllib3.PoolManager.request"),
      "http-client", "makes an HTTP request", sink="ssrf", sink_args=(0,), sink_kwargs=("url",), severity="high", source="network"),
    R("py.requests-request", ("requests.request", "requests.Session.request", "httpx.request"), "http-client", "makes an HTTP request",
      sink="ssrf", sink_args=(1,), sink_kwargs=("url",), severity="high", source="network"),
    R("py.urllib", ("urllib.request.urlopen", "urllib.request.Request", "urllib.urlopen", "urllib2.urlopen", "urllib2.Request",
                    "urlopen", "urllib.request.urlretrieve", "urlretrieve"),
      "http-client", "fetches a URL", sink="ssrf", sink_args=(0,), severity="high", source="network"),
    R("py.http-client", ("http.client.HTTPConnection", "http.client.HTTPSConnection", "httplib.HTTPConnection", "pycurl.Curl"),
      "http-client", "opens an HTTP connection", sink="ssrf", sink_args=(0,), severity="high"),
    R("py.socket", ("socket.socket", "socket.create_server", "socket.socketpair", "socket.fromfd"),
      "network", "creates a network socket"),
    R("py.socket-connect", ("socket.socket.connect", "socket.socket.connect_ex", "socket.create_connection"), "network",
      "connects to a remote host", sink="ssrf", sink_args=(0,), severity="medium"),
    R("py.socket-listen", ("socket.socket.bind", "socket.socket.listen", "socket.socket.accept"), "network", "listens for connections"),
    R("py.socket-recv", ("*.recv", "*.recvfrom", "*.recv_into", "*.recvmsg"), "network", "receives data from a socket",
      source="network", confidence=0.8),
    R("py.socket-send", ("*.sendall", "*.sendto", "socket.socket.send"), "network", "sends data over a socket", confidence=0.8),
    R("py.ssl-unverified", ("ssl._create_unverified_context", "ssl._create_stdlib_context"), "network",
      "creates a TLS context that skips certificate checks", flag="medium", flag_title="TLS certificate verification disabled"),
    R("py.ssl", ("ssl.wrap_socket", "ssl.create_default_context", "ssl.SSLContext"), "network", "sets up TLS"),
    R("py.telnet-ftp", ("telnetlib.Telnet", "ftplib.FTP", "ftplib.FTP_TLS", "poplib.POP3", "imaplib.IMAP4", "imaplib.IMAP4_SSL"),
      "network", "speaks a cleartext/legacy network protocol"),
    R("py.smtp", ("smtplib.SMTP", "smtplib.SMTP_SSL", "*.sendmail", "*.send_message"), "email", "sends email", confidence=0.8),
    R("py.dns", ("socket.gethostbyname", "socket.gethostbyname_ex", "socket.getaddrinfo", "dns.resolver.resolve",
                 "dns.resolver.query", "dns.resolver.Resolver"), "dns", "resolves DNS names"),
    R("py.scapy", ("scapy.all.send", "scapy.all.sendp", "scapy.all.sr", "scapy.all.sr1", "scapy.all.srp", "scapy.all.sniff",
                   "scapy.all.IP", "scapy.all.TCP", "scapy.all.UDP", "scapy.all.ARP", "scapy.all.Ether"),
      "network", "builds / sends / sniffs raw packets (scapy)"),
    R("py.pwntools", ("pwn.remote", "pwn.process", "pwn.ELF", "pwn.ROP", "pwn.p64", "pwn.p32", "pwn.u64", "pwn.u32", "pwn.flat",
                      "pwn.cyclic", "pwn.cyclic_find", "pwn.asm", "pwn.context", "pwn.gdb.attach", "pwn.listen", "pwn.ssh",
                      "pwnlib.tubes.remote.remote", "pwnlib.tubes.process.process"),
      "exploit", "uses pwntools (CTF binary-exploitation framework)"),
    # --- web framework ---------------------------------------------------------
    R("py.flask-app", ("flask.Flask", "Flask", "fastapi.FastAPI", "FastAPI", "bottle.Bottle", "django.urls.path", "aiohttp.web.Application",
                       "tornado.web.Application", "sanic.Sanic", "starlette.applications.Starlette"),
      "http-server", "creates a web application"),
    R("py.flask-run", ("flask.Flask.run", "Flask.run", "app.run", "uvicorn.run", "*.run_simple"), "http-server",
      "starts a web server", check=_flask_debug),
    R("py.redirect", ("flask.redirect", "redirect", "django.shortcuts.redirect", "django.http.HttpResponseRedirect",
                      "HttpResponseRedirect", "starlette.responses.RedirectResponse", "RedirectResponse"),
      "redirect", "redirects the client", sink="redirect", sink_args=(0,), severity="medium"),
    R("py.response", ("flask.make_response", "make_response", "django.http.HttpResponse", "HttpResponse",
                      "starlette.responses.HTMLResponse", "HTMLResponse", "Response"),
      "http-server", "builds an HTTP response", sink="xss", sink_args=(0,), severity="medium", confidence=0.7),
    R("py.set-cookie", ("*.set_cookie",), "auth", "sets a cookie", confidence=0.8),
    R("py.session", ("flask.session", "session.get"), "auth", "reads the user session", confidence=0.6),
    R("py.login", ("flask_login.login_user", "login_user", "django.contrib.auth.authenticate", "authenticate",
                   "django.contrib.auth.login", "check_password_hash", "werkzeug.security.check_password_hash",
                   "generate_password_hash", "werkzeug.security.generate_password_hash"),
      "auth", "authenticates a user / checks a password hash", confidence=0.8),
    R("py.flask-args", ("request.get_json", "flask.request.get_json", "request.get_data", "*.get_argument", "*.get_query_argument",
                        "*.get_body_argument", "*.get_arguments"), "http-server", "reads data from the HTTP request", source="http"),
    # --- crypto / auth / encoding -------------------------------------------------
    R("py.weak-hash", ("hashlib.md5", "hashlib.sha1", "hashlib.new", "Crypto.Hash.MD5.new", "Crypto.Hash.SHA1.new"), "crypto",
      "computes an MD5/SHA-1 digest", flag="low", flag_title="Weak hash algorithm (MD5/SHA-1)", check=_hash_weak,
      note="collision-broken; unsuitable for passwords or signatures"),
    R("py.hash", ("hashlib.sha256", "hashlib.sha512", "hashlib.sha3_256", "hashlib.blake2b", "hashlib.pbkdf2_hmac", "hashlib.scrypt",
                  "hmac.new", "hmac.digest"), "crypto", "computes a hash / HMAC"),
    R("py.compare-digest", ("hmac.compare_digest", "secrets.compare_digest"), "auth", "compares secrets in constant time"),
    R("py.cipher", ("Crypto.Cipher.AES.new", "Cryptodome.Cipher.AES.new", "AES.new", "cryptography.fernet.Fernet", "Fernet",
                    "cryptography.hazmat.primitives.ciphers.Cipher", "Cipher", "nacl.secret.SecretBox"), "crypto",
      "encrypts / decrypts data", check=_aes_mode),
    R("py.weak-cipher", ("Crypto.Cipher.DES.new", "Crypto.Cipher.ARC4.new", "Crypto.Cipher.Blowfish.new", "DES.new", "ARC4.new",
                         "*.modes.ECB", "modes.ECB", "algorithms.ARC4", "algorithms.TripleDES"),
      "crypto", "uses a weak cipher or ECB mode", flag="medium", flag_title="Weak cipher / ECB mode"),
    R("py.rsa", ("Crypto.PublicKey.RSA.generate", "RSA.generate", "RSA.import_key", "rsa.generate_private_key", "*.load_pem_private_key"),
      "crypto", "works with RSA keys"),
    R("py.bcrypt", ("bcrypt.hashpw", "bcrypt.checkpw", "bcrypt.gensalt", "passlib.hash.*", "argon2.PasswordHasher"), "auth",
      "hashes / verifies passwords"),
    R("py.jwt-encode", ("jwt.encode",), "auth", "creates a signed JWT"),
    R("py.jwt-decode", ("jwt.decode",), "auth", "decodes / verifies a JWT", check=_jwt_decode),
    R("py.random", ("random.random", "random.randint", "random.choice", "random.choices", "random.randrange", "random.getrandbits",
                    "random.seed", "random.shuffle", "random.sample"),
      "random", "uses the non-cryptographic PRNG (random module)", note="predictable; secrets/os.urandom are the safe choice for tokens"),
    R("py.secure-random", ("secrets.token_hex", "secrets.token_urlsafe", "secrets.token_bytes", "secrets.choice", "os.urandom",
                           "uuid.uuid4"), "random", "generates cryptographically secure random data"),
    R("py.b64", ("base64.b64decode", "base64.b64encode", "base64.urlsafe_b64decode", "base64.urlsafe_b64encode", "base64.b32decode",
                 "base64.b85decode", "base64.a85decode", "base64.decodebytes", "base64.standard_b64decode"), "encoding",
      "base64-encodes / decodes data"),
    R("py.hexcodec", ("binascii.unhexlify", "binascii.hexlify", "binascii.a2b_base64", "bytes.fromhex", "*.fromhex", "codecs.decode",
                      "codecs.encode", "urllib.parse.unquote", "urllib.parse.unquote_plus"), "encoding", "decodes / encodes data"),
    # --- environment / input ------------------------------------------------------------
    R("py.getenv", ("os.getenv", "os.environ.get", "os.getenvb", "dotenv.get_key"), "env", "reads an environment variable", source="env"),
    R("py.putenv", ("os.putenv", "os.environ.setdefault", "dotenv.load_dotenv", "load_dotenv"), "env", "loads / changes environment variables"),
    R("py.input", ("input", "raw_input", "getpass.getpass", "sys.stdin.read", "sys.stdin.readline", "sys.stdin.readlines"),
      "input", "reads user input from the terminal", source="stdin"),
    R("py.argparse", ("argparse.ArgumentParser", "*.add_argument", "optparse.OptionParser", "click.command", "click.option", "typer.Typer"),
      "input", "defines command-line options"),
    R("py.parse-args", ("*.parse_args", "*.parse_known_args", "getopt.getopt", "getopt.gnu_getopt"), "input",
      "parses command-line arguments", source="argv"),
    # --- host / process -----------------------------------------------------------------
    R("py.recon", ("platform.system", "platform.node", "platform.platform", "platform.uname", "platform.release", "os.uname",
                   "socket.gethostname", "getpass.getuser", "os.getlogin", "os.getuid", "os.geteuid", "os.getcwd", "psutil.process_iter",
                   "psutil.net_connections", "psutil.users"), "recon", "reads information about the host / user"),
    R("py.setuid", ("os.setuid", "os.setgid", "os.seteuid", "os.setegid", "os.setreuid", "os.setresuid", "os.chroot", "os.setsid"),
      "privilege", "changes process identity / confinement"),
    R("py.fork", ("os.fork", "os.kill", "os.killpg", "os.waitpid", "signal.signal", "os.dup2", "os.dup", "os.pipe", "os.openpty",
                  "os.forkpty"), "process", "manages processes / file descriptors"),
    R("py.threads", ("threading.Thread", "multiprocessing.Process", "multiprocessing.Pool", "concurrent.futures.ThreadPoolExecutor",
                     "concurrent.futures.ProcessPoolExecutor", "asyncio.gather", "asyncio.run", "asyncio.create_task"),
      "concurrency", "runs work concurrently"),
    R("py.sleep", ("time.sleep", "asyncio.sleep"), "concurrency", "pauses execution"),
    R("py.ctypes", ("ctypes.CDLL", "ctypes.cdll.LoadLibrary", "ctypes.WinDLL", "ctypes.windll", "ctypes.CFUNCTYPE", "ctypes.cast",
                    "ctypes.memmove", "ctypes.create_string_buffer", "ctypes.c_char_p", "ctypes.pointer", "ctypes.byref"),
      "memory", "calls native code / manipulates raw memory via ctypes"),
    R("py.mmap", ("mmap.mmap",), "memory", "maps a file or anonymous memory"),
    R("py.winreg", ("winreg.*", "_winreg.*"), "registry", "reads / writes the Windows registry"),
    R("py.clipboard", ("pyperclip.paste", "pyperclip.copy"), "keylogging", "reads / writes the clipboard"),
    R("py.screen", ("PIL.ImageGrab.grab", "ImageGrab.grab", "pyautogui.screenshot", "mss.mss"), "recon", "captures the screen"),
    R("py.keyboard", ("pynput.keyboard.Listener", "keyboard.Listener", "keyboard.on_press", "keyboard.hook", "keyboard.read_key"),
      "keylogging", "listens to keyboard input"),
    # --- sanitizers --------------------------------------------------------------------
    R("py.sanitize", ("shlex.quote", "pipes.quote", "html.escape", "cgi.escape", "markupsafe.escape", "flask.escape", "escape",
                      "bleach.clean", "werkzeug.utils.secure_filename", "secure_filename", "os.path.basename", "urllib.parse.quote",
                      "urllib.parse.quote_plus", "re.escape", "int", "float", "bool", "len", "ord", "hash", "uuid.UUID",
                      "ipaddress.ip_address", "ipaddress.ip_network", "*.hexdigest", "*.isdigit", "*.isalnum"),
      "encoding", "escapes / converts a value", sanitizer=True, confidence=0.5),
]

MEMBERS = [
    M("py.argv", ("sys.argv",), "input", "command-line arguments", source="argv"),
    M("py.environ", ("os.environ",), "env", "environment variables", source="env"),
    M("py.stdin", ("sys.stdin",), "input", "standard input", source="stdin"),
    M("py.flask-request", ("*.request.args", "*.request.form", "*.request.values", "*.request.json", "*.request.data",
                           "*.request.files", "*.request.cookies", "*.request.headers", "*.request.view_args", "*.request.stream",
                           "*.request.GET", "*.request.POST", "*.request.COOKIES", "*.request.META", "*.request.body",
                           "*.request.FILES", "*.request.query_params", "*.request.path_params", "*.request.query",
                           "*.request.forms", "*.request.params", "*.request.url", "*.request.path", "*.request.full_path",
                           "*.request.query_string", "*.request.match_info", "*.request.content"),
      "http-server", "data from the HTTP request", source="http"),
    M("py.secret-key", ("*.secret_key", "*.SECRET_KEY", "*.config.SECRET_KEY"), "auth", "the app's session-signing key", mode="write"),
]

KV = list(COMMON_KV)

PARAM_SOURCES = [
    ParamSourceRule(("Request", "HttpRequest", "WebSocket"), "http", "framework request object"),
    ParamSourceRule(("UploadFile", "Form(", "Query(", "Body(", "Header(", "Cookie(", "File("), "http", "FastAPI request parameter"),
]

IMPORTS = [
    ImportHint("subprocess", "exec", "process execution"),
    ImportHint("os", "fs", "operating-system interfaces (files, processes, env)"),
    ImportHint("pty", "exec", "pseudo-terminals"),
    ImportHint("socket", "network", "raw network sockets"),
    ImportHint("ssl", "network", "TLS"),
    ImportHint("requests", "http-client", "HTTP client"),
    ImportHint("httpx", "http-client", "HTTP client"),
    ImportHint("urllib", "http-client", "URL handling / HTTP client"),
    ImportHint("aiohttp", "http-client", "async HTTP client/server"),
    ImportHint("flask", "http-server", "Flask web framework"),
    ImportHint("fastapi", "http-server", "FastAPI web framework"),
    ImportHint("django", "http-server", "Django web framework"),
    ImportHint("bottle", "http-server", "Bottle web framework"),
    ImportHint("tornado", "http-server", "Tornado web framework"),
    ImportHint("jinja2", "template", "Jinja2 templates"),
    ImportHint("sqlite3", "sql", "SQLite database"),
    ImportHint("pymysql", "sql", "MySQL client"),
    ImportHint("psycopg2", "sql", "PostgreSQL client"),
    ImportHint("sqlalchemy", "sql", "SQLAlchemy ORM"),
    ImportHint("pymongo", "nosql", "MongoDB client"),
    ImportHint("pickle", "deserialize", "pickle serialization (unsafe on untrusted data)"),
    ImportHint("marshal", "deserialize", "marshal serialization"),
    ImportHint("yaml", "deserialize", "YAML parsing"),
    ImportHint("hashlib", "crypto", "hashing"),
    ImportHint("hmac", "crypto", "HMAC"),
    ImportHint("Crypto", "crypto", "PyCryptodome"),
    ImportHint("Cryptodome", "crypto", "PyCryptodome"),
    ImportHint("cryptography", "crypto", "cryptography library"),
    ImportHint("jwt", "auth", "JSON Web Tokens"),
    ImportHint("bcrypt", "auth", "password hashing"),
    ImportHint("base64", "encoding", "base64 encoding"),
    ImportHint("binascii", "encoding", "binary/ASCII conversions"),
    ImportHint("codecs", "encoding", "codecs"),
    ImportHint("ctypes", "memory", "native calls / raw memory"),
    ImportHint("paramiko", "ssh", "SSH client"),
    ImportHint("pexpect", "exec", "interactive program automation"),
    ImportHint("pwn", "exploit", "pwntools CTF framework"),
    ImportHint("pwnlib", "exploit", "pwntools CTF framework"),
    ImportHint("scapy", "network", "packet crafting / sniffing"),
    ImportHint("impacket", "network", "Windows network protocols (SMB, MSRPC, Kerberos)"),
    ImportHint("ldap3", "ldap", "LDAP client"),
    ImportHint("ldap", "ldap", "LDAP client"),
    ImportHint("lxml", "xml", "XML parsing"),
    ImportHint("xml", "xml", "XML parsing"),
    ImportHint("winreg", "registry", "Windows registry"),
    ImportHint("argparse", "input", "command-line parsing"),
    ImportHint("threading", "concurrency", "threads"),
    ImportHint("multiprocessing", "concurrency", "process pools"),
    ImportHint("asyncio", "concurrency", "async I/O"),
    ImportHint("zipfile", "compression", "zip archives"),
    ImportHint("tarfile", "compression", "tar archives"),
    ImportHint("smtplib", "email", "SMTP client"),
    ImportHint("dns", "dns", "DNS resolution"),
    ImportHint("random", "random", "non-cryptographic random numbers"),
    ImportHint("secrets", "random", "cryptographic random numbers"),
    ImportHint("pynput", "keylogging", "keyboard/mouse listeners"),
    ImportHint("keyboard", "keylogging", "keyboard hooks"),
]

RULES = LanguageRules(
    language="python",
    api=API,
    members=MEMBERS,
    kv=KV,
    param_sources=PARAM_SOURCES,
    imports=IMPORTS,
    receiver_propagators=("append", "extend", "insert", "add", "update", "setdefault", "appendleft", "put"),
    comparators=("hmac.compare_digest", "secrets.compare_digest", "*.startswith", "*.endswith"),
    route_methods=("path", "re_path", "url", "add_url_rule", "add_route", "add_get", "add_post", "add_put", "add_delete"),
)
