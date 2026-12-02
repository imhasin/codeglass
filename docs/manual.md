# Manual

```
codeglass app.py                         # explain one file, full depth: every section, annotated source, no display limits
codeglass src/                           # walk a directory (skips symlinks, node_modules, vendor, build dirs)
curl -s http://target/ | codeglass -     # stdin; language detected from content
codeglass -l rust snippet.txt            # force the language
codeglass --no-annotate exploit.c        # drop the annotated source listing
codeglass --brief app.py                 # per-section display limits for a shorter read
codeglass -s security,flows app.js       # only some sections
codeglass --min-severity medium app.go   # hide low/info findings
codeglass --json -o report.json page.html
codeglass --reveal config.py             # show secret values / compared literals unmasked
codeglass --list-languages
codeglass --list-rules go
```

Sections: `summary`, `entry`, `structure`, `behaviour`, `flows`, `web`, `strings`, `security`, `notes`, `explain`.

| Option | Meaning |
|---|---|
| `-l/--lang` | python, javascript, typescript, tsx, php, ruby, bash, c, cpp, csharp, go, rust, html, css (aliases: py, js, ts, rb, c++, cs, golang, rs, sh, shell ...) |
| `--json` | JSON report (see below) |
| `-o FILE` | write the report to FILE, created `0600`, refusing to follow a symlink at that path |
| `--no-annotate` | omit the source listing with notes under each line (on by default; prints the input verbatim, cleaned of control characters) |
| `--min-severity` | hide findings below a level |
| `--fail-on LEVEL` | exit status 3 if any finding is at or above LEVEL |
| `--reveal` | do not mask secrets or compared literals |
| `--no-scansecret` | built-in secret rules only |
| `--max-bytes`, `--timeout`, `--max-files` | input size cap per file (default 5 MiB), parser timeout per unit (default 10 s), directory walk cap (default 500) |
| `--brief` | apply per-section display limits (default: no limits, everything shown) |

Exit status: 0 ok, 1 nothing could be analysed / write failed, 2 bad arguments, 3 `--fail-on` threshold hit.

## Languages

| Language | Extensions | Notes |
|---|---|---|
| Python | .py .pyw .pyi | Flask, FastAPI, Django, aiohttp/Starlette routes; 104 API rules |
| JavaScript | .js .mjs .cjs .jsx | Node (Express, Koa, Fastify, NestJS), browser DOM, Electron; 82 API rules |
| TypeScript / TSX | .ts .mts .cts .tsx | shares the JavaScript rule pack; NestJS decorators, JSX props |
| PHP | .php .phtml .php5 .inc ... | superglobals as sources, LFI/RFI, command injection, SQLi, object injection (unserialize), XXE, upload and `../` filter checks, type juggling; 59 API rules |
| Ruby | .rb .erb .rake | params/cookies/request/session as sources, command injection (system/exec/backticks/Open3), eval, send/public_send reflection, ERB SSTI, Marshal and unsafe YAML/Oj deserialization, ActiveRecord SQLi, path traversal, SSRF |
| Shell (bash/sh) | .sh .bash .zsh .ksh | reads it as the thing a privileged user runs: eval/source, `curl | sh`, tar/chown wildcard injection, unquoted `[[ == ]]` globbing, SUID/world-writable chmod, PATH-hijack, credentials on argv; 20 API rules |
| C / C++ | .c .h / .cpp .cc .cxx .hpp ... | libc/POSIX, OpenSSL, C++ streams/filesystem; 68 API rules |
| C# | .cs .csx | ASP.NET Core attributes and conventions, ADO.NET/EF/Dapper, formatters; 63 API rules |
| Go | .go | net/http, gin, echo, fiber, chi/mux; 70 API rules |
| Rust | .rs | std, actix-web, axum, rocket, reqwest, sqlx/diesel, libc; 106 API rules |
| HTML | .html .htm .vue .aspx .cshtml .jsp .ejs ... | forms, hidden inputs, scripts, inline handlers, `javascript:` URLs, comments; every `<script>`, `on*=` handler and `javascript:` URL is analysed as JS with real line numbers |
| CSS | .css | `@import`, `url()`, hidden elements, attribute-selector + `url()` exfiltration patterns |

Without an extension, the language comes from the shebang, then content heuristics plus a trial parse of the top candidates.
