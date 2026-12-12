"""JavaScript / TypeScript rule pack (Node.js and browser)."""

from __future__ import annotations

from typing import Optional

from .base import ApiRule, CallView, ImportHint, KVRule, LanguageRules, MemberRule, ParamSourceRule
from .common import COMMON_KV

R = ApiRule
M = MemberRule


def _spawn(cv: CallView) -> Optional[dict]:
    opts = " ".join(cv.arg_texts[1:])
    if "shell: true" in opts.replace("'", "").replace('"', "") or "shell:true" in opts.replace(" ", ""):
        return {"severity": "critical", "note": "shell: true - the command is interpreted by a shell"}
    if cv.mentions_shell():
        return {"severity": "critical", "note": "explicitly runs a shell (sh -c / cmd /c)"}
    return {"severity": "high"}


def _timer(cv: CallView) -> Optional[dict]:
    # setTimeout("code", n) evaluates a string; setTimeout(fn, n) does not
    t = cv.arg_text(0).lstrip()
    if cv.arg(0) is not None or t.startswith(("'", '"', "`")) or "+" in t:
        return {"note": "first argument is a string, which is evaluated as code"}
    return {"skip": True}


def _require(cv: CallView) -> Optional[dict]:
    return {"skip": True} if cv.arg(0) is not None else None


def _hash(cv: CallView) -> Optional[dict]:
    a = (cv.arg(0) or "").lower()
    if a in ("md5", "sha1", "md4", "rsa-md5"):
        return {"flag": "low", "flag_title": "Weak hash algorithm (MD5/SHA-1)",
                "note": "collision-broken; unsuitable for passwords or signatures"}
    return None


def _cipher(cv: CallView) -> Optional[dict]:
    a = (cv.arg(0) or "").lower()
    if "ecb" in a or a.startswith(("des", "rc4", "rc2", "bf-", "blowfish")):
        return {"flag": "medium", "flag_title": "Weak cipher / ECB mode"}
    return None


def _post_message(cv: CallView) -> Optional[dict]:
    if cv.arg(1) == "*":
        return {"flag": "low", "flag_title": "postMessage to any origin ('*')",
                "note": "the message is delivered whatever site is loaded in the target window"}
    return None


def _set_attr(cv: CallView) -> Optional[dict]:
    a = (cv.arg(0) or "").lower()
    if a.startswith("on") or a in ("href", "src", "srcdoc", "action", "formaction", "data", "xlink:href"):
        return {"note": f"sets the '{a}' attribute"}
    return {"sink": None}


API = [
    # --- process execution (Node) -----------------------------------------------
    R("js.cp-exec", ("child_process.exec", "child_process.execSync", "exec", "execSync", "shelljs.exec", "shell.exec"), "exec",
      "runs a command through the system shell", sink="command", sink_args=(0,), severity="critical"),
    R("js.cp-execfile", ("child_process.execFile", "child_process.execFileSync", "execFile", "execFileSync"), "exec",
      "runs a program with an argument list", sink="command", sink_args=(0, 1), severity="high", check=_spawn),
    R("js.cp-spawn", ("child_process.spawn", "child_process.spawnSync", "spawn", "spawnSync", "child_process.fork", "execa",
                      "execa.command", "execa.execaCommand", "cross-spawn"),
      "exec", "starts a child process", sink="command", sink_args=(0, 1), severity="high", check=_spawn),
    R("js.electron-open", ("shell.openExternal", "electron.shell.openExternal", "shell.openPath"), "exec",
      "opens a URL/path with the OS default handler", sink="command", sink_args=(0,), severity="high"),
    R("js.pipe", ("*.stdout.pipe", "*.stdin.pipe", "*.stderr.pipe", "*.pipe"), "process", "pipes one stream into another",
      confidence=0.5),
    R("js.process", ("process.exit", "process.kill", "process.chdir", "process.setuid", "process.setgid", "cluster.fork",
                     "worker_threads.Worker", "Worker"), "process", "controls processes / workers"),
    # --- dynamic code ------------------------------------------------------------
    R("js.eval", ("eval", "window.eval", "globalThis.eval", "execScript", "window.execScript"), "code-eval",
      "evaluates a string as JavaScript", sink="code", sink_args=(0,), severity="critical"),
    R("js.function-ctor", ("Function", "window.Function"), "code-eval", "builds a function from a source string",
      sink="code", severity="critical"),
    R("js.timer-string", ("setTimeout", "setInterval", "window.setTimeout", "window.setInterval", "setImmediate"), "code-eval",
      "schedules code; a string argument is evaluated", sink="code", sink_args=(0,), severity="high", check=_timer),
    R("js.vm", ("vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script", "vm.compileFunction",
                "vm2.VM.run", "*.VM.run", "*.NodeVM.run"),
      "code-eval", "runs code in a Node vm context (not a security boundary)", sink="code", sink_args=(0,), severity="critical"),
    R("js.execjs", ("*.webContents.executeJavaScript", "*.executeJavaScript"), "code-eval", "runs JavaScript inside a page",
      sink="code", sink_args=(0,), severity="high"),
    R("js.require-dyn", ("require", "import"), "reflection", "loads a module whose name is computed at runtime",
      sink="reflection", sink_args=(0,), severity="high", check=_require),
    # --- DOM sinks ---------------------------------------------------------------
    R("js.doc-write", ("document.write", "document.writeln", "*.document.write", "*.document.writeln"), "dom-sink",
      "writes raw HTML into the document", sink="xss", sink_args=(0,), severity="high"),
    R("js.insert-html", ("*.insertAdjacentHTML",), "dom-sink", "inserts raw HTML next to an element", sink="xss", sink_args=(1,),
      severity="high"),
    R("js.contextual-fragment", ("*.createContextualFragment", "*.parseFromString", "*.setHTMLUnsafe", "*.parseHTMLUnsafe"),
      "dom-sink", "parses an HTML string into DOM nodes", sink="xss", sink_args=(0,), severity="high"),
    R("js.set-attribute", ("*.setAttribute",), "dom-sink", "sets an element attribute", sink="xss", sink_args=(1,), severity="high",
      check=_set_attr),
    R("js.jquery-html", ("$.html", "jQuery.html", "$.append", "$.prepend", "$.after", "$.before", "$.replaceWith", "$.wrap",
                         "$.wrapAll", "$.wrapInner", "$.prependTo", "$.appendTo", "jQuery.append", "jQuery.prepend",
                         "$.parseHTML", "jQuery.parseHTML", "$.globalEval", "jQuery.globalEval"),
      "dom-sink", "inserts HTML through jQuery", sink="xss", sink_args=(0,), severity="high"),
    R("js.jquery-selector", ("$", "jQuery"), "dom-sink", "jQuery selector / HTML constructor", sink="xss", sink_args=(0,),
      severity="medium", confidence=0.6, check=lambda cv: {"skip": True} if cv.arg(0) is not None else None),
    R("js.angular-bypass", ("*.bypassSecurityTrustHtml", "*.bypassSecurityTrustScript", "*.bypassSecurityTrustUrl",
                            "*.bypassSecurityTrustResourceUrl", "*.bypassSecurityTrustStyle", "*.trustAsHtml", "$sce.trustAs"),
      "dom-sink", "disables Angular's built-in sanitizer for a value", sink="xss", sink_args=(0,), severity="high"),
    R("js.navigate", ("location.assign", "location.replace", "window.location.assign", "window.location.replace",
                      "document.location.assign", "document.location.replace", "window.open", "open"),
      "redirect", "navigates the browser to a URL", sink="redirect", sink_args=(0,), severity="medium", confidence=0.8,
      note="javascript: URLs here execute script"),
    R("js.dom-query", ("document.getElementById", "document.querySelector", "document.querySelectorAll",
                       "document.getElementsByClassName", "document.getElementsByTagName", "document.getElementsByName",
                       "document.createElement"),
      "dom-source", "looks up / creates DOM elements", confidence=0.5),
    R("js.dom-listener", ("*.addEventListener", "*.removeEventListener"), "dom-source", "registers an event handler", confidence=0.7),
    R("js.prompt", ("prompt", "window.prompt"), "input", "asks the user for input", source="user"),
    # --- browser storage / messaging ---------------------------------------------------
    R("js.storage-get", ("localStorage.getItem", "sessionStorage.getItem", "window.localStorage.getItem",
                         "window.sessionStorage.getItem"), "storage", "reads browser storage", source="storage"),
    R("js.storage-set", ("localStorage.setItem", "sessionStorage.setItem", "window.localStorage.setItem",
                         "window.sessionStorage.setItem", "localStorage.removeItem", "localStorage.clear", "indexedDB.open"),
      "storage", "writes browser storage"),
    R("js.post-message", ("*.postMessage",), "messaging", "sends a cross-window message", check=_post_message),
    # --- HTTP client --------------------------------------------------------------------
    R("js.fetch", ("fetch", "window.fetch", "node-fetch", "axios", "axios.get", "axios.post", "axios.put", "axios.delete",
                   "axios.patch", "axios.head", "axios.request", "axios.create", "got", "got.get", "got.post", "superagent.get",
                   "superagent.post", "request", "request.get", "request.post", "needle", "ky", "ky.get", "ky.post",
                   "$.ajax", "$.get", "$.post", "$.getJSON", "$.getScript", "jQuery.ajax", "jQuery.get", "jQuery.post",
                   "$http.get", "$http.post", "*.HttpClient.get", "*.HttpClient.post", "this.http.get", "this.http.post"),
      "http-client", "makes an HTTP request", sink="ssrf", sink_args=(0,), severity="high", source="network"),
    R("js.xhr", ("XMLHttpRequest", "XMLHttpRequest.open", "XMLHttpRequest.send", "ActiveXObject"), "http-client",
      "makes an HTTP request (XMLHttpRequest)", sink="ssrf", sink_args=(1,), severity="high",
      check=lambda cv: None if cv.name.endswith(".open") else {"sink": None}),
    R("js.node-http", ("http.request", "https.request", "http.get", "https.get"), "http-client", "makes an HTTP request (Node core)",
      sink="ssrf", sink_args=(0,), severity="high", source="network"),
    R("js.beacon", ("navigator.sendBeacon",), "http-client", "sends data to a URL in the background", sink="ssrf", sink_args=(0,),
      severity="medium"),
    R("js.websocket", ("WebSocket", "io", "io.connect", "EventSource", "socket.io-client", "ws"), "network",
      "opens a WebSocket / streaming connection", sink="ssrf", sink_args=(0,), severity="medium"),
    R("js.net", ("net.connect", "net.createConnection", "net.Socket", "net.Socket.connect", "tls.connect", "dgram.createSocket"),
      "network", "opens a raw TCP/UDP/TLS connection"),
    R("js.net-server", ("net.createServer", "tls.createServer", "http.createServer", "https.createServer", "http2.createServer"),
      "http-server", "starts a network server"),
    R("js.dns", ("dns.lookup", "dns.resolve", "dns.resolveTxt", "dns.promises.lookup"), "dns", "resolves DNS names"),
    # --- server side --------------------------------------------------------------------
    R("js.express", ("express", "koa", "Koa", "fastify", "hapi.server", "Hapi.server", "restify.createServer", "express.Router"),
      "http-server", "creates a web application / router"),
    R("js.listen", ("*.listen",), "http-server", "starts listening for connections", confidence=0.6),
    R("js.static", ("express.static", "serve-static", "koa-static"), "http-server", "serves files from a directory"),
    R("js.res-send", ("res.send", "res.write", "res.end", "response.send", "response.write", "reply.send", "ctx.body",
                      "res.jsonp"), "http-server", "writes the HTTP response body", sink="xss", sink_args=(0,),
      severity="medium", confidence=0.7),
    R("js.res-json", ("res.json", "response.json", "reply.json"), "http-server", "sends a JSON response"),
    R("js.res-redirect", ("res.redirect", "response.redirect", "reply.redirect", "ctx.redirect"), "redirect",
      "redirects the client", sink="redirect", severity="medium"),
    R("js.res-sendfile", ("res.sendFile", "res.download", "response.sendFile", "reply.sendFile", "send"), "fs-read",
      "sends a file to the client", sink="path", sink_args=(0,), severity="high", confidence=0.8),
    R("js.res-render", ("res.render", "response.render"), "template", "renders a server-side template", sink="path",
      sink_args=(0,), severity="medium", confidence=0.8),
    R("js.res-header", ("res.setHeader", "res.header", "res.set", "res.append", "response.setHeader"), "http-server",
      "sets an HTTP response header", sink="header", sink_args=(1,), severity="low", confidence=0.7),
    R("js.res-cookie", ("res.cookie", "res.clearCookie", "cookies.set", "Cookies.set", "cookie.serialize"), "auth", "sets a cookie"),
    R("js.session", ("express-session", "session", "cookie-session", "cookieSession", "passport.authenticate",
                     "passport.use"), "auth", "configures sessions / authentication", confidence=0.7),
    R("js.cors", ("cors",), "http-server", "enables CORS"),
    # --- templates ------------------------------------------------------------------------
    R("js.template-compile", ("ejs.render", "ejs.compile", "pug.render", "pug.compile", "jade.render", "Handlebars.compile",
                              "handlebars.compile", "nunjucks.renderString", "_.template", "lodash.template", "doT.template",
                              "Mustache.render", "mustache.render", "eta.render", "Vue.compile", "twig.twig"),
      "template", "compiles / renders a template from a string", sink="template", sink_args=(0,), severity="critical",
      note="user data inside the template source means server-side template injection"),
    # --- SQL / NoSQL ----------------------------------------------------------------------------
    R("js.sql-query", ("*.query", "*.execute", "*.raw", "*.whereRaw", "*.orderByRaw", "*.havingRaw", "knex.raw",
                       "sequelize.query", "*.$queryRawUnsafe", "*.$executeRawUnsafe", "*.unsafe",
                       "db.prepare", "db.run", "db.exec", "database.prepare", "database.run", "database.exec",
                       "stmt.run", "stmt.get", "stmt.all"),
      "sql", "runs a SQL query", sink="sql", sink_args=(0,), severity="critical", confidence=0.6,
      note="safe when the SQL text is constant and values go in the parameters array"),
    R("js.sql-connect", ("mysql.createConnection", "mysql.createPool", "mysql2.createConnection", "pg.Pool", "pg.Client", "Pool",
                         "Client", "sqlite3.Database", "better-sqlite3", "Sequelize", "knex", "mongoose.connect",
                         "MongoClient.connect", "redis.createClient"), "sql", "connects to a database", confidence=0.6),
    R("js.nosql", ("*.findOne", "*.findOneAndUpdate", "*.findOneAndDelete", "*.updateOne", "*.updateMany", "*.deleteOne",
                   "*.deleteMany", "*.aggregate", "*.countDocuments", "*.$where"),
      "nosql", "queries a MongoDB-style database", sink="nosql", sink_args=(0,), severity="high", confidence=0.6,
      note="a query object taken from parsed JSON can carry operators such as $ne / $gt / $where"),
    # --- files -----------------------------------------------------------------------------
    R("js.fs-read", ("fs.readFile", "fs.readFileSync", "fs.createReadStream", "fs.promises.readFile", "fsPromises.readFile",
                     "readFile", "readFileSync", "fs.readdir", "fs.readdirSync", "fs.opendir"),
      "fs-read", "reads a file / directory", sink="path", sink_args=(0,), severity="high", source="file"),
    R("js.fs-write", ("fs.writeFile", "fs.writeFileSync", "fs.appendFile", "fs.appendFileSync", "fs.createWriteStream",
                      "fs.promises.writeFile", "fsPromises.writeFile", "writeFile", "writeFileSync"),
      "fs-write", "writes a file", sink="path", sink_args=(0,), severity="high"),
    R("js.fs-delete", ("fs.unlink", "fs.unlinkSync", "fs.rm", "fs.rmSync", "fs.rmdir", "fs.rmdirSync", "fs.rename", "fs.renameSync",
                       "fs.chmod", "fs.chmodSync", "fs.chown", "fs.symlink", "fs.copyFile", "fs.cp"),
      "fs-write", "deletes / moves / changes files", sink="path", sink_args=(0,), severity="high"),
    R("js.fs-meta", ("fs.existsSync", "fs.stat", "fs.statSync", "fs.access", "fs.accessSync", "fs.mkdir", "fs.mkdirSync",
                     "fs.watch"), "fs", "inspects the filesystem"),
    R("js.path", ("path.join", "path.resolve", "path.normalize"), "fs", "builds a filesystem path", confidence=0.6,
      note="path.join does not stop ../ traversal"),
    R("js.unzip", ("unzipper.Extract", "adm-zip", "*.extractAllTo", "*.extractEntryTo", "tar.x", "tar.extract",
                   "zlib.gunzip", "zlib.inflate", "zlib.unzip"), "compression", "extracts archives / decompresses data"),
    # --- deserialization ------------------------------------------------------------------------
    R("js.unserialize", ("node-serialize.unserialize", "serialize.unserialize", "unserialize", "funcster.deepDeserialize",
                         "*.deepDeserialize", "serialize-to-js.deserialize"),
      "deserialize", "deserializes data that may contain functions", sink="deserialize", sink_args=(0,), severity="critical",
      flag="high", flag_title="Unsafe JavaScript deserializer",
      note="node-serialize style deserializers evaluate embedded function definitions"),
    R("js.yaml", ("yaml.load", "js-yaml.load", "jsyaml.load", "YAML.parse", "yaml.parse"), "deserialize", "parses YAML",
      sink="deserialize", sink_args=(0,), severity="medium", confidence=0.7),
    R("js.v8-deserialize", ("v8.deserialize", "BSON.deserialize", "bson.deserialize"), "deserialize", "deserializes binary data",
      sink="deserialize", sink_args=(0,), severity="medium"),
    R("js.json", ("JSON.parse",), "encoding", "parses JSON"),
    R("js.merge", ("_.merge", "_.mergeWith", "_.defaultsDeep", "_.set", "_.setWith", "lodash.merge", "$.extend", "jQuery.extend",
                   "merge", "deepmerge", "Object.assign", "*.deepExtend", "hoek.merge", "dot-prop.set"),
      "reflection", "deep-merges / sets properties on an object", sink="reflection", severity="medium", confidence=0.6,
      note="merging attacker-shaped objects can pollute Object.prototype (__proto__ / constructor.prototype)"),
    R("js.regexp", ("RegExp",), "regex", "builds a regular expression", sink="regex", sink_args=(0,), severity="low"),
    # --- crypto / auth / encoding ------------------------------------------------------------------------
    R("js.hash", ("crypto.createHash", "createHash", "crypto.createHmac", "createHmac"), "crypto", "computes a hash / HMAC",
      check=_hash),
    R("js.md5-lib", ("md5", "CryptoJS.MD5", "CryptoJS.SHA1", "sha1"), "crypto", "computes an MD5/SHA-1 digest", flag="low",
      flag_title="Weak hash algorithm (MD5/SHA-1)"),
    R("js.cipher", ("crypto.createCipheriv", "crypto.createDecipheriv", "createCipheriv", "createDecipheriv"), "crypto",
      "encrypts / decrypts data", check=_cipher),
    R("js.cipher-legacy", ("crypto.createCipher", "crypto.createDecipher"), "crypto", "encrypts with a password-derived key and no IV",
      flag="medium", flag_title="Deprecated createCipher (no IV, weak key derivation)"),
    R("js.cryptojs", ("CryptoJS.AES.encrypt", "CryptoJS.AES.decrypt", "CryptoJS.DES.encrypt", "CryptoJS.DES.decrypt",
                      "CryptoJS.enc.Base64.parse", "CryptoJS.enc.Utf8.parse", "CryptoJS.HmacSHA256", "CryptoJS.SHA256"),
      "crypto", "uses CryptoJS (client-side crypto: keys in the page are visible to the user)"),
    R("js.webcrypto", ("crypto.subtle.*", "window.crypto.subtle.*", "crypto.getRandomValues", "crypto.randomBytes", "crypto.randomUUID",
                       "crypto.pbkdf2", "crypto.pbkdf2Sync", "crypto.scrypt", "crypto.scryptSync", "crypto.generateKeyPair",
                       "crypto.createSign", "crypto.createVerify", "crypto.publicEncrypt", "crypto.privateDecrypt"),
      "crypto", "uses platform cryptography"),
    R("js.math-random", ("Math.random",), "random", "uses the non-cryptographic PRNG (Math.random)",
      note="predictable; crypto.getRandomValues / randomBytes are the safe choice for tokens"),
    R("js.jwt-sign", ("jwt.sign", "jsonwebtoken.sign", "jose.SignJWT", "*.SignJWT"), "auth", "creates a signed JWT"),
    R("js.jwt-verify", ("jwt.verify", "jsonwebtoken.verify", "jose.jwtVerify"), "auth", "verifies a JWT"),
    R("js.jwt-decode", ("jwt.decode", "jsonwebtoken.decode", "jwt_decode", "jwtDecode", "jose.decodeJwt"), "auth",
      "decodes a JWT WITHOUT checking its signature",
      note="the payload is untrusted: anyone can edit it; only verify() proves who issued it"),
    R("js.bcrypt", ("bcrypt.hash", "bcrypt.compare", "bcrypt.hashSync", "bcrypt.compareSync", "bcryptjs.compare", "argon2.hash",
                    "argon2.verify"), "auth", "hashes / verifies passwords"),
    R("js.timing-safe", ("crypto.timingSafeEqual",), "auth", "compares secrets in constant time"),
    R("js.atob", ("atob", "window.atob", "btoa", "window.btoa", "Buffer.from", "unescape", "escape", "decodeURIComponent",
                  "decodeURI", "String.fromCharCode", "String.fromCodePoint", "TextDecoder", "*.TextDecoder.decode"),
      "encoding", "decodes / encodes data"),
    # --- env / input -------------------------------------------------------------------------------
    R("js.dotenv", ("dotenv.config", "require.config"), "env", "loads environment variables from a .env file"),
    R("js.readline", ("readline.createInterface", "*.question", "prompt-sync"), "input", "reads input from the terminal",
      source="stdin", confidence=0.7),
    R("js.os-info", ("os.hostname", "os.userInfo", "os.platform", "os.networkInterfaces", "os.homedir", "os.tmpdir", "os.type",
                     "os.release", "os.arch", "os.cpus"), "recon", "reads information about the host"),
    R("js.ipc", ("ipcRenderer.send", "ipcRenderer.invoke", "ipcRenderer.sendSync", "ipcMain.on", "ipcMain.handle",
                 "contextBridge.exposeInMainWorld"), "ipc", "sends / handles Electron IPC messages"),
    R("js.electron-window", ("BrowserWindow", "electron.BrowserWindow", "*.loadURL", "*.loadFile"), "process",
      "creates / loads an Electron window"),
    R("js.sleep", ("setTimeout", "setInterval"), "concurrency", "schedules a callback", confidence=0.3),
    # --- sanitizers --------------------------------------------------------------------------------
    R("js.sanitize", ("DOMPurify.sanitize", "*.sanitize", "sanitizeHtml", "sanitize-html", "xss", "escapeHtml", "escape-html",
                      "_.escape", "validator.escape", "he.encode", "encodeURIComponent", "encodeURI", "parseInt", "parseFloat",
                      "Number", "Boolean", "Math.floor", "Math.round", "path.basename", "shellescape", "shell-quote.quote",
                      "mysql.escape", "*.escape", "SqlString.escape", "*.escapeId", "*.isInteger", "Number.isInteger", "uuid.validate",
                      "*.length"),
      "encoding", "escapes / converts a value", sanitizer=True, confidence=0.5),
]

MEMBERS = [
    # untrusted input
    M("js.req", ("*.req.query", "*.req.body", "*.req.params", "*.req.headers", "*.req.cookies", "*.req.signedCookies",
                 "*.req.files", "*.req.file", "*.req.url", "*.req.originalUrl", "*.req.path", "*.req.hostname", "*.req.rawHeaders",
                 "*.request.query", "*.request.body", "*.request.params", "*.request.headers", "*.request.cookies",
                 "*.request.url", "*.ctx.query", "*.ctx.params", "*.ctx.request.body", "*.ctx.request.query", "*.ctx.querystring",
                 "*.ctx.headers", "*.ctx.cookies", "*.event.body", "*.event.queryStringParameters", "*.event.pathParameters",
                 "*.event.headers"),
      "http-server", "data from the HTTP request", source="http"),
    M("js.location", ("location.hash", "location.search", "location.href", "location.pathname", "*.location.hash",
                      "*.location.search", "*.location.href", "*.location.pathname", "document.URL", "document.documentURI",
                      "document.baseURI", "document.referrer", "window.name", "*.URL.searchParams", "location"),
      "dom-source", "URL / referrer data controlled by whoever crafted the link", source="dom"),
    M("js.cookie-read", ("document.cookie",), "storage", "the page's cookies", source="storage"),
    M("js.storage", ("localStorage", "sessionStorage", "window.localStorage", "window.sessionStorage"), "storage",
      "browser storage", source="storage"),
    M("js.form-value", ("*.getElementById.value", "*.querySelector.value", "*.getElementsByName.value", "*.elements.value",
                        "*.target.value", "*.currentTarget.value", "*.getElementById.innerText", "*.getElementById.textContent"),
      "input", "text typed into a form field", source="user"),
    M("js.argv", ("process.argv",), "input", "command-line arguments", source="argv"),
    M("js.env", ("process.env",), "env", "environment variables", source="env"),
    M("js.stdin", ("process.stdin",), "input", "standard input", source="stdin"),
    M("js.msg-data", ("*.data.message",), "messaging", "message payload", source="message", confidence=0.4),
    # sinks (writes)
    M("js.innerhtml", ("*.innerHTML", "*.outerHTML"), "dom-sink", "replaces an element's HTML", mode="write", sink="xss",
      severity="high"),
    M("js.srcdoc", ("*.srcdoc",), "dom-sink", "sets an iframe's HTML content", mode="write", sink="xss", severity="high"),
    M("js.location-write", ("location", "location.href", "window.location", "window.location.href", "document.location",
                            "document.location.href", "*.location.href", "top.location", "parent.location"),
      "redirect", "navigates the browser", mode="write", sink="redirect", severity="medium",
      note="javascript: URLs here execute script"),
    M("js.script-src", ("*.src", "*.href", "*.action", "*.formAction", "*.data"), "dom-sink", "sets a URL attribute on an element",
      mode="write", sink="redirect", severity="low", confidence=0.4),
    M("js.cookie-write", ("document.cookie",), "storage", "sets a cookie", mode="write"),
    M("js.onmessage", ("window.onmessage", "self.onmessage", "onmessage"), "messaging", "handles cross-window messages", mode="write"),
    M("js.event-handler", ("*.onclick", "*.onload", "*.onerror", "*.onsubmit", "*.onchange", "*.oninput", "*.onkeyup",
                           "*.onkeydown", "*.onmouseover"), "dom-source", "assigns an event handler", mode="write"),
    M("js.proto", ("*.__proto__", "*.constructor.prototype"), "reflection", "writes to an object prototype", mode="any",
      flag="medium", flag_title="Prototype access", note="writes through __proto__ / constructor.prototype affect every object"),
    M("js.tls-env", ("process.env.NODE_TLS_REJECT_UNAUTHORIZED",), "network", "disables TLS verification for the whole process",
      mode="write", flag="medium", flag_title="TLS certificate verification disabled"),
    M("js.dangerous-html", ("*.dangerouslySetInnerHTML",), "dom-sink", "React raw HTML injection", mode="any", sink="xss",
      severity="high"),
]

KV = list(COMMON_KV) + [
    KVRule("kv.react-dangerous-html", ("dangerouslySetInnerHTML",), (), "dom-sink", "React dangerouslySetInnerHTML", "low",
           "renders raw HTML (React escapes everything else)", note="XSS if the __html value includes user data"),
    KVRule("kv.spawn-shell", ("shell",), ("true",), "exec", "child_process option shell: true", "low",
           "the command is run through a shell, so metacharacters are interpreted"),
]

PARAM_SOURCES = [
    ParamSourceRule(("Request", "express.Request", "FastifyRequest", "NextRequest", "IncomingMessage", "NextApiRequest"), "http",
                    "HTTP request object"),
    ParamSourceRule(("MessageEvent",), "message", "postMessage event"),
]

IMPORTS = [
    ImportHint("child_process", "exec", "process execution"),
    ImportHint("fs", "fs", "filesystem"),
    ImportHint("fs/promises", "fs", "filesystem (promises)"),
    ImportHint("path", "fs", "path handling"),
    ImportHint("net", "network", "raw TCP sockets"),
    ImportHint("tls", "network", "TLS sockets"),
    ImportHint("dgram", "network", "UDP sockets"),
    ImportHint("http", "http-server", "HTTP client/server"),
    ImportHint("https", "http-server", "HTTPS client/server"),
    ImportHint("express", "http-server", "Express web framework"),
    ImportHint("koa", "http-server", "Koa web framework"),
    ImportHint("fastify", "http-server", "Fastify web framework"),
    ImportHint("@nestjs", "http-server", "NestJS framework"),
    ImportHint("next", "http-server", "Next.js"),
    ImportHint("axios", "http-client", "HTTP client"),
    ImportHint("node-fetch", "http-client", "HTTP client"),
    ImportHint("got", "http-client", "HTTP client"),
    ImportHint("crypto", "crypto", "cryptography"),
    ImportHint("crypto-js", "crypto", "CryptoJS"),
    ImportHint("jsonwebtoken", "auth", "JSON Web Tokens"),
    ImportHint("jose", "auth", "JOSE / JWT"),
    ImportHint("bcrypt", "auth", "password hashing"),
    ImportHint("passport", "auth", "authentication middleware"),
    ImportHint("mysql", "sql", "MySQL client"),
    ImportHint("mysql2", "sql", "MySQL client"),
    ImportHint("pg", "sql", "PostgreSQL client"),
    ImportHint("sqlite3", "sql", "SQLite"),
    ImportHint("sequelize", "sql", "Sequelize ORM"),
    ImportHint("knex", "sql", "Knex query builder"),
    ImportHint("mongoose", "nosql", "MongoDB ODM"),
    ImportHint("mongodb", "nosql", "MongoDB client"),
    ImportHint("redis", "nosql", "Redis client"),
    ImportHint("node-serialize", "deserialize", "node-serialize (unsafe deserializer)"),
    ImportHint("serialize-javascript", "deserialize", "serialize-javascript"),
    ImportHint("js-yaml", "deserialize", "YAML parsing"),
    ImportHint("vm", "code-eval", "Node vm module"),
    ImportHint("vm2", "code-eval", "vm2 sandbox"),
    ImportHint("ejs", "template", "EJS templates"),
    ImportHint("pug", "template", "Pug templates"),
    ImportHint("handlebars", "template", "Handlebars templates"),
    ImportHint("lodash", "reflection", "lodash utilities"),
    ImportHint("electron", "process", "Electron desktop app framework"),
    ImportHint("ws", "network", "WebSocket server/client"),
    ImportHint("socket.io", "network", "Socket.IO"),
    ImportHint("os", "recon", "host information"),
    ImportHint("dotenv", "env", "environment loading"),
    ImportHint("readline", "input", "terminal input"),
    ImportHint("dns", "dns", "DNS resolution"),
    ImportHint("zlib", "compression", "compression"),
]

RULES = LanguageRules(
    language="javascript",
    api=API,
    members=MEMBERS,
    kv=KV,
    param_sources=PARAM_SOURCES,
    imports=IMPORTS,
    receiver_propagators=("push", "unshift", "set", "append", "add", "concat", "splice", "write"),
    comparators=("crypto.timingSafeEqual", "*.localeCompare", "*.startsWith", "*.endsWith", "*.includes"),
    route_methods=("get", "post", "put", "delete", "patch", "all", "options", "head", "use", "route", "del"),
)
