"""Go rule pack."""

from __future__ import annotations

from typing import Optional

from .base import ApiRule, CallView, ImportHint, LanguageRules, MemberRule, ParamSourceRule
from .common import COMMON_KV

R = ApiRule
M = MemberRule


def _command(cv: CallView) -> Optional[dict]:
    if cv.mentions_shell():
        return {"severity": "critical", "note": "runs a shell (sh -c / cmd /c) with a command string"}
    return {"severity": "high", "note": "no shell: input controls the program or its arguments"}


def _writer_sink(cv: CallView) -> Optional[dict]:
    # fmt.Fprintf(w, ...) / io.WriteString(w, ...) only matter when w is the HTTP response
    if "ResponseWriter" in cv.arg_type(0) or "Context" in cv.arg_type(0):
        return None
    return {"sink": None}


API = [
    # --- process execution ----------------------------------------------------------
    R("go.exec-command", ("exec.Command", "exec.CommandContext", "os/exec.Command", "os/exec.CommandContext"), "exec",
      "prepares an external command", sink="command", severity="high", check=_command),
    R("go.exec-run", ("exec.Command.Run", "exec.Command.Output", "exec.Command.CombinedOutput", "exec.Command.Start",
                      "exec.CommandContext.Run", "exec.CommandContext.Output", "exec.CommandContext.CombinedOutput"),
      "exec", "runs the prepared command"),
    R("go.syscall-exec", ("syscall.Exec", "syscall.ForkExec", "syscall.StartProcess", "os.StartProcess", "unix.Exec"), "exec",
      "replaces / starts a process directly", sink="command", severity="high"),
    R("go.dup2", ("syscall.Dup2", "syscall.Dup3", "unix.Dup2", "unix.Dup3"), "process", "redirects file descriptors"),
    R("go.process", ("os.Exit", "os.Getpid", "syscall.Kill", "os.FindProcess", "signal.Notify", "syscall.Setsid"), "process",
      "manages processes / signals"),
    # --- reflection / native ------------------------------------------------------------
    R("go.plugin", ("plugin.Open", "*.Lookup"), "reflection", "loads a Go plugin / looks up a symbol", confidence=0.7),
    R("go.reflect", ("reflect.ValueOf", "reflect.TypeOf", "*.MethodByName", "*.FieldByName"), "reflection", "uses reflection",
      confidence=0.7),
    R("go.unsafe", ("unsafe.Pointer", "unsafe.Slice", "unsafe.String", "unsafe.Add"), "memory", "converts pointers with package unsafe"),
    R("go.syscall", ("syscall.Syscall", "syscall.Syscall6", "syscall.RawSyscall", "syscall.SyscallN", "unix.Syscall"), "memory",
      "makes a raw system call"),
    R("go.dll", ("syscall.NewLazyDLL", "syscall.LoadDLL", "windows.NewLazySystemDLL", "windows.NewLazyDLL", "windows.LoadDLL",
                 "syscall.MustLoadDLL", "*.NewProc", "*.FindProc", "*.MustFindProc"),
      "reflection", "loads a native library / resolves a function by name"),
    R("go.proc-call", ("*.NewProc.Call", "*.FindProc.Call", "*.MustFindProc.Call"), "memory", "calls a native function resolved at runtime"),
    R("go.cgo", ("C.*",), "memory", "calls C code through cgo", confidence=0.7),
    # --- SQL ---------------------------------------------------------------------------
    R("go.sql-query", ("*.Query", "*.QueryRow", "*.Exec", "*.Prepare", "*.Raw", "*.Select", "*.Queryx", "*.QueryRowx",
                       "*.MustExec", "*.NamedExec"),
      "sql", "runs a SQL statement", sink="sql", sink_args=(0,), severity="critical", confidence=0.6,
      note="safe when the SQL text is constant and values are passed as extra arguments ($1 / ?)"),
    R("go.sql-query-ctx", ("*.QueryContext", "*.QueryRowContext", "*.ExecContext", "*.PrepareContext", "*.SelectContext",
                           "*.GetContext"), "sql", "runs a SQL statement", sink="sql", sink_args=(1,), severity="critical",
      confidence=0.6),
    R("go.sql-open", ("sql.Open", "sqlx.Open", "sqlx.Connect", "gorm.Open", "pgx.Connect", "pgxpool.New", "mongo.Connect",
                      "redis.NewClient"), "sql", "opens a database connection"),
    R("go.mongo", ("*.FindOne", "*.UpdateOne", "*.DeleteMany", "*.Aggregate"), "nosql", "queries MongoDB", sink="nosql",
      sink_args=(1,), severity="high", confidence=0.5),
    # --- templates / HTML -----------------------------------------------------------------
    R("go.template-trust", ("template.HTML", "template.JS", "template.URL", "template.CSS", "template.HTMLAttr", "template.JSStr",
                            "html/template.HTML"), "template", "marks a string as trusted (skips html/template escaping)",
      sink="xss", sink_args=(0,), severity="high"),
    R("go.template-parse", ("template.New.Parse", "*.New.Parse", "template.Must", "template.ParseFiles", "template.ParseGlob",
                            "text/template.New"), "template", "parses a template", sink="template", sink_args=(0,), severity="high",
      confidence=0.7, check=lambda cv: None if cv.name.endswith(".Parse") else {"sink": None}),
    R("go.template-exec", ("*.Execute", "*.ExecuteTemplate"), "template", "renders a template", confidence=0.6),
    # --- files --------------------------------------------------------------------------
    R("go.file-read", ("os.Open", "os.ReadFile", "ioutil.ReadFile", "os.ReadDir", "ioutil.ReadDir", "os.DirFS", "os.Stat", "os.Lstat"),
      "fs-read", "reads a file / directory", sink="path", sink_args=(0,), severity="high", source="file"),
    R("go.file-write", ("os.Create", "os.OpenFile", "os.WriteFile", "ioutil.WriteFile", "os.Remove", "os.RemoveAll", "os.Rename",
                        "os.Chmod", "os.Chown", "os.Mkdir", "os.MkdirAll", "os.Symlink", "os.Link", "os.Truncate",
                        "ioutil.TempFile", "os.CreateTemp"),
      "fs-write", "writes / deletes / changes files", sink="path", sink_args=(0,), severity="high"),
    R("go.filepath", ("filepath.Join", "path.Join", "filepath.Clean", "filepath.Abs"), "fs", "builds a filesystem path",
      confidence=0.6, note="Join/Clean do not stop ../ escaping a base directory"),
    R("go.walk", ("filepath.Walk", "filepath.WalkDir", "fs.WalkDir", "filepath.Glob"), "fs-read", "walks a directory tree"),
    R("go.servefile", ("http.ServeFile", "http.ServeContent"), "fs-read", "serves a file over HTTP", sink="path", sink_args=(2,),
      severity="high"),
    R("go.fileserver", ("http.FileServer", "http.Dir", "http.FS", "http.StripPrefix"), "http-server", "serves a directory over HTTP"),
    R("go.archive", ("zip.OpenReader", "zip.NewReader", "tar.NewReader", "gzip.NewReader"), "compression", "reads archives"),
    # --- HTTP client / network --------------------------------------------------------------
    R("go.http-get", ("http.Get", "http.Post", "http.PostForm", "http.Head", "http.Client.Get", "http.Client.Post",
                      "http.Client.Head", "resty.R"), "http-client", "makes an HTTP request", sink="ssrf", sink_args=(0,),
      severity="high", source="network"),
    R("go.http-newrequest", ("http.NewRequest",), "http-client", "builds an HTTP request", sink="ssrf", sink_args=(1,), severity="high"),
    R("go.http-newrequest-ctx", ("http.NewRequestWithContext",), "http-client", "builds an HTTP request", sink="ssrf",
      sink_args=(2,), severity="high"),
    R("go.http-do", ("http.Client.Do", "*.Client.Do", "http.DefaultClient.Do"), "http-client", "sends an HTTP request",
      source="network"),
    R("go.http-client", ("http.Client", "http.Transport"), "http-client", "configures an HTTP client"),
    R("go.dial", ("net.Dial", "net.DialTimeout", "net.DialTCP", "net.DialUDP", "tls.Dial", "net.Dialer.Dial", "websocket.Dial",
                  "*.Dialer.DialContext"), "network", "connects to a remote host", sink="ssrf", sink_args=(1,), severity="medium"),
    R("go.listen", ("net.Listen", "net.ListenTCP", "net.ListenUDP", "net.ListenPacket", "tls.Listen", "net.Listen.Accept"),
      "network", "listens for connections"),
    R("go.conn-read", ("net.Dial.Read", "net.Listen.Accept.Read", "bufio.NewReader.ReadString", "*.Conn.Read"), "network",
      "reads from a connection", source="network", out_args=(0,), confidence=0.7),
    R("go.dns", ("net.LookupHost", "net.LookupIP", "net.LookupTXT", "net.LookupCNAME", "net.LookupMX", "net.ResolveTCPAddr"),
      "dns", "resolves DNS names"),
    R("go.ssh", ("ssh.Dial", "ssh.NewClientConn", "*.NewSession", "*.Session.Run", "*.Session.CombinedOutput"), "ssh",
      "opens an SSH session / runs a remote command", confidence=0.8),
    R("go.ssh-insecure", ("ssh.InsecureIgnoreHostKey",), "ssh", "skips SSH host key verification", flag="low",
      flag_title="SSH host key not verified"),
    R("go.smtp", ("smtp.SendMail", "smtp.Dial", "smtp.PlainAuth"), "email", "sends email"),
    # --- HTTP server ------------------------------------------------------------------------------
    R("go.listen-serve", ("http.ListenAndServe", "http.ListenAndServeTLS", "*.ListenAndServe", "*.ListenAndServeTLS", "http.Serve",
                          "*.Run", "*.Start"), "http-server", "starts an HTTP server", confidence=0.6),
    R("go.router", ("http.NewServeMux", "mux.NewRouter", "gin.Default", "gin.New", "echo.New", "chi.NewRouter", "fiber.New",
                    "httprouter.New"), "http-server", "creates an HTTP router"),
    R("go.redirect", ("http.Redirect",), "redirect", "redirects the client", sink="redirect", sink_args=(2,), severity="medium"),
    R("go.redirect-fw", ("*.Redirect",), "redirect", "redirects the client", sink="redirect", sink_args=(1,), severity="medium",
      confidence=0.6),
    R("go.write-response", ("fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln", "io.WriteString", "io.Copy"), "http-server",
      "writes to a stream (the HTTP response when given the ResponseWriter)", sink="xss", sink_args=(1, 2, 3, 4, 5),
      severity="medium", check=_writer_sink),
    R("go.cookie", ("http.SetCookie", "*.SetCookie", "*.Cookie"), "auth", "reads / sets cookies", confidence=0.7),
    R("go.header", ("*.Header.Set", "*.Header.Add"), "http-server", "sets an HTTP header", sink="header", sink_args=(1,),
      severity="low", confidence=0.7),
    # --- crypto / auth / encoding ---------------------------------------------------------------------
    R("go.weak-hash", ("md5.New", "md5.Sum", "sha1.New", "sha1.Sum"), "crypto", "computes an MD5/SHA-1 digest", flag="low",
      flag_title="Weak hash algorithm (MD5/SHA-1)"),
    R("go.hash", ("sha256.New", "sha256.Sum256", "sha512.New", "sha512.Sum512", "hmac.New", "pbkdf2.Key", "scrypt.Key",
                  "argon2.IDKey", "argon2.Key"), "crypto", "computes a hash / derives a key"),
    R("go.weak-cipher", ("des.NewCipher", "des.NewTripleDESCipher", "rc4.NewCipher"), "crypto", "uses a weak cipher",
      flag="medium", flag_title="Weak cipher (DES / 3DES / RC4)"),
    R("go.cipher", ("aes.NewCipher", "cipher.NewGCM", "cipher.NewCBCEncrypter", "cipher.NewCBCDecrypter", "cipher.NewCTR",
                    "cipher.NewCFBEncrypter", "cipher.NewCFBDecrypter", "rsa.GenerateKey", "rsa.EncryptPKCS1v15",
                    "rsa.DecryptPKCS1v15", "rsa.EncryptOAEP", "rsa.DecryptOAEP", "x509.ParsePKCS1PrivateKey"),
      "crypto", "encrypts / decrypts data"),
    R("go.math-rand", ("math/rand.Intn", "math/rand.Int", "math/rand.Int63", "math/rand.Seed", "math/rand.Read",
                       "math/rand.Float64", "math/rand.Perm", "math/rand/v2.IntN", "math/rand/v2.N"),
      "random", "uses the non-cryptographic PRNG (math/rand)", note="predictable; crypto/rand is the safe choice for tokens"),
    R("go.crypto-rand", ("crypto/rand.Read", "crypto/rand.Int", "crypto/rand.Text"), "random", "generates secure random data"),
    R("go.bcrypt", ("bcrypt.GenerateFromPassword", "bcrypt.CompareHashAndPassword"), "auth", "hashes / verifies passwords"),
    R("go.jwt", ("jwt.Parse", "jwt.ParseWithClaims", "jwt.NewWithClaims", "jwt.New", "*.SignedString", "jwt.NewParser"), "auth",
      "creates / parses JWTs"),
    R("go.jwt-unverified", ("*.ParseUnverified", "jwt.ParseUnverified"), "auth", "parses a JWT WITHOUT checking its signature",
      flag="medium", flag_title="JWT parsed without verification"),
    R("go.subtle", ("subtle.ConstantTimeCompare", "hmac.Equal"), "auth", "compares secrets in constant time"),
    R("go.encoding", ("base64.StdEncoding.DecodeString", "base64.URLEncoding.DecodeString", "base64.RawStdEncoding.DecodeString",
                      "base64.RawURLEncoding.DecodeString", "base64.StdEncoding.EncodeToString", "hex.DecodeString",
                      "hex.EncodeToString", "url.QueryUnescape", "url.PathUnescape"), "encoding", "decodes / encodes data"),
    R("go.json", ("json.Unmarshal", "json.NewDecoder", "json.Marshal", "xml.Unmarshal", "yaml.Unmarshal", "gob.NewDecoder"),
      "encoding", "parses structured data"),
    # --- env / input / host -----------------------------------------------------------------------------------
    R("go.getenv", ("os.Getenv", "os.LookupEnv", "os.Environ", "os.ExpandEnv"), "env", "reads environment variables", source="env"),
    R("go.setenv", ("os.Setenv", "os.Unsetenv", "godotenv.Load"), "env", "changes / loads environment variables"),
    R("go.flag", ("flag.String", "flag.Int", "flag.Bool", "flag.Arg", "flag.Args", "flag.StringVar", "flag.IntVar",
                  "pflag.String", "*.Flags.GetString", "*.PersistentFlags.GetString"),
      "input", "reads command-line flags", source="argv"),
    R("go.flag-parse", ("flag.Parse", "cobra.Command", "*.Execute"), "input", "parses command-line flags", confidence=0.6),
    R("go.scan", ("fmt.Scan", "fmt.Scanln", "fmt.Scanf"), "input", "reads input from stdin", source="stdin",
      out_args=(0, 1, 2, 3, 4, 5, 6)),
    R("go.sscan", ("fmt.Sscanf", "fmt.Sscan", "fmt.Fscan", "fmt.Fscanf"), "input", "parses formatted text", out_args=(2, 3, 4, 5, 6)),
    R("go.scanner", ("bufio.NewScanner", "bufio.NewReader"), "input", "reads a stream line by line"),
    R("go.recon", ("os.Hostname", "os.Getuid", "os.Geteuid", "os.Getwd", "user.Current", "net.Interfaces", "runtime.GOOS",
                   "os.Executable"), "recon", "reads information about the host / user"),
    R("go.setuid", ("syscall.Setuid", "syscall.Setgid", "syscall.Chroot", "unix.Setuid"), "privilege", "changes process identity"),
    R("go.sleep", ("time.Sleep", "time.NewTicker", "time.Tick", "time.After"), "concurrency", "waits / ticks"),
    R("go.goroutine-sync", ("sync.WaitGroup", "errgroup.Group", "context.WithTimeout", "context.WithCancel"), "concurrency",
      "coordinates goroutines"),
    R("go.registry", ("registry.OpenKey", "registry.CreateKey", "*.SetStringValue", "*.GetStringValue", "registry.DeleteKey"),
      "registry", "reads / writes the Windows registry"),
    # --- sanitizers ---------------------------------------------------------------------------------------------------
    R("go.sanitize", ("strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint", "strconv.ParseFloat", "strconv.ParseBool",
                      "html.EscapeString", "template.HTMLEscapeString", "template.JSEscapeString", "url.QueryEscape",
                      "url.PathEscape", "filepath.Base", "path.Base", "uuid.Parse", "net.ParseIP", "regexp.QuoteMeta", "len"),
      "encoding", "escapes / converts a value", sanitizer=True, confidence=0.5),
]

MEMBERS = [
    M("go.args", ("os.Args",), "input", "command-line arguments", source="argv"),
    M("go.stdin", ("os.Stdin",), "input", "standard input", source="stdin"),
    M("go.request", ("*.URL.Query", "*.URL.RawQuery", "*.URL.Path", "*.Form", "*.PostForm", "*.MultipartForm", "*.Body",
                     "*.FormValue", "*.PostFormValue", "*.Header.Get", "*.Cookie", "*.Cookies", "mux.Vars", "*.PathValue",
                     "*.RequestURI"),
      "http-server", "data from the HTTP request", source="http", confidence=0.7),
    M("go.cmd-stdio", ("*.Stdin", "*.Stdout", "*.Stderr"), "process", "attaches a command's standard streams", mode="write",
      confidence=0.7),
    M("go.cmd-dir", ("*.Dir", "*.Env", "*.Path", "*.Args"), "exec", "configures a command", mode="write", confidence=0.3),
]

PARAM_SOURCES = [
    ParamSourceRule(("http.Request",), "http", "net/http request"),
    ParamSourceRule(("gin.Context",), "http", "gin request context"),
    ParamSourceRule(("echo.Context",), "http", "echo request context"),
    ParamSourceRule(("fiber.Ctx",), "http", "fiber request context"),
    ParamSourceRule(("fasthttp.RequestCtx",), "http", "fasthttp request context"),
    ParamSourceRule(("net.Conn",), "network", "network connection"),
]

IMPORTS = [
    ImportHint("os/exec", "exec", "process execution"),
    ImportHint("os", "fs", "files, env, processes"),
    ImportHint("syscall", "process", "raw system calls"),
    ImportHint("golang.org/x/sys/unix", "process", "raw system calls"),
    ImportHint("golang.org/x/sys/windows", "process", "Windows API"),
    ImportHint("unsafe", "memory", "unsafe pointer operations"),
    ImportHint("net", "network", "sockets"),
    ImportHint("net/http", "http-server", "HTTP client/server"),
    ImportHint("crypto/tls", "network", "TLS"),
    ImportHint("golang.org/x/crypto/ssh", "ssh", "SSH"),
    ImportHint("database/sql", "sql", "SQL databases"),
    ImportHint("github.com/jmoiron/sqlx", "sql", "sqlx"),
    ImportHint("gorm.io/gorm", "sql", "GORM ORM"),
    ImportHint("go.mongodb.org/mongo-driver", "nosql", "MongoDB driver"),
    ImportHint("html/template", "template", "HTML templates (auto-escaping)"),
    ImportHint("text/template", "template", "text templates (NO HTML escaping)"),
    ImportHint("crypto", "crypto", "cryptography"),
    ImportHint("math/rand", "random", "non-cryptographic random"),
    ImportHint("encoding/base64", "encoding", "base64"),
    ImportHint("encoding/hex", "encoding", "hex"),
    ImportHint("github.com/gin-gonic/gin", "http-server", "Gin web framework"),
    ImportHint("github.com/labstack/echo", "http-server", "Echo web framework"),
    ImportHint("github.com/gofiber/fiber", "http-server", "Fiber web framework"),
    ImportHint("github.com/gorilla/mux", "http-server", "gorilla/mux router"),
    ImportHint("github.com/go-chi/chi", "http-server", "chi router"),
    ImportHint("github.com/golang-jwt/jwt", "auth", "JWT"),
    ImportHint("golang.org/x/crypto/bcrypt", "auth", "bcrypt"),
    ImportHint("plugin", "reflection", "Go plugins"),
    ImportHint("reflect", "reflection", "reflection"),
    ImportHint("archive/zip", "compression", "zip archives"),
    ImportHint("flag", "input", "command-line flags"),
    ImportHint("bufio", "input", "buffered I/O"),
    ImportHint("C", "memory", "cgo (C interop)"),
]

RULES = LanguageRules(
    language="go",
    api=API,
    members=MEMBERS,
    kv=list(COMMON_KV),
    param_sources=PARAM_SOURCES,
    imports=IMPORTS,
    receiver_propagators=("WriteString", "Write", "WriteByte", "WriteRune", "Add", "Set", "Store"),
    comparators=("strings.EqualFold", "strings.Compare", "bytes.Equal", "subtle.ConstantTimeCompare", "hmac.Equal",
                 "strings.HasPrefix", "strings.HasSuffix", "strings.Contains"),
    route_methods=("HandleFunc", "Handle", "GET", "POST", "PUT", "DELETE", "PATCH", "Any", "Get", "Post", "Put", "Delete",
                   "Patch", "Group", "Static", "Route", "Method"),
)
