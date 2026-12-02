# codeglass

Offline code explainer for CTFs. Paste a page's source or a tool's code and get:

- what kind of program it is and where execution starts
- a structural map (imports, types, functions, call graph)
- what each function does, by category, with line numbers
- where untrusted input enters, and whether it reaches something dangerous
- the web surface (routes, forms, hidden inputs, requests, handlers, DOM sinks, CSS)
- decoded strings (base64, hex, percent-encoding, char codes, JWTs), flag-format strings and comments worth reading
- security flags, kept apart from the explanation, each with a fix

Everything runs locally. Nothing leaves the machine unless `--explain` is passed.

```
$ codeglass flask_app.py -s summary,flows
flask_app.py — Python
57 lines, 1298 bytes, language by extension, parse clean

Summary
  • Looks like: web server / API (Flask) with 5 routes
  • Python, 57 lines: 7 functions, 5 imports.
  • What it does: runs OS commands; deserializes data; queries a SQL database; renders templates; ...
  • Routes: POST /ping, ANY /user/<name>, ANY /load, POST /login, ANY /safe.
  • Untrusted data flows: 5 (HTTP request data → OS command execution; HTTP request data → SQL query; ...)

Data flows (untrusted input → sensitive operation)
  HTTP request data → OS command execution  confidence 0.81  in ping
      L26    HTTP request data: request.form.get
      L26    host = …
      L27    passed to run_ping()
      L14    sink: subprocess.check_output
```

## Install

Install with [pipx](https://pipx.pypa.io/), so codeglass gets its own isolated environment and a `codeglass` command on your PATH:

```
pipx install git+https://github.com/imhasin/codeglass
```

With the optional extras (shared secret engine, and the SDK for `--explain`):

```
pipx install "codeglass[secrets,llm] @ git+https://github.com/imhasin/codeglass"
```

Upgrade or remove it:

```
pipx upgrade codeglass
pipx uninstall codeglass
```

From a local checkout:

```
pipx install .                    # core: tree-sitter + official grammar wheels, no network at runtime
pipx install -e .                 # editable, for hacking on codeglass itself
pip install -e '.[dev]'           # in a venv, to run the tests (pytest)
```

| Extra | Adds |
|---|---|
| `secrets` | scansecret-core, the shared secret-detection engine (falls back to built-in rules without it) |
| `llm` | the anthropic SDK for the optional `--explain` layer |
| `dev` | pytest |

Python 3.10+. Grammars come from the official `tree-sitter-<lang>` wheels, so parsing never downloads anything.

## Usage

```
codeglass app.py                         # explain one file
codeglass src/                           # walk a directory (skips symlinks, node_modules, vendor, build dirs)
curl -s http://target/ | codeglass -     # stdin; language detected from content
codeglass -l rust snippet.txt            # force the language
codeglass --annotate exploit.c           # append the source with per-line notes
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
| `-l/--lang` | python, javascript, typescript, tsx, c, cpp, csharp, go, rust, html, css (aliases: py, js, ts, c++, cs, golang, rs ...) |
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
| C / C++ | .c .h / .cpp .cc .cxx .hpp ... | libc/POSIX, OpenSSL, C++ streams/filesystem; 68 API rules |
| C# | .cs .csx | ASP.NET Core attributes and conventions, ADO.NET/EF/Dapper, formatters; 63 API rules |
| Go | .go | net/http, gin, echo, fiber, chi/mux; 70 API rules |
| Rust | .rs | std, actix-web, axum, rocket, reqwest, sqlx/diesel, libc; 106 API rules |
| HTML | .html .htm .vue .php .aspx .cshtml .jsp .ejs ... | forms, hidden inputs, scripts, inline handlers, `javascript:` URLs, comments; every `<script>`, `on*=` handler and `javascript:` URL is analysed as JS with real line numbers |
| CSS | .css | `@import`, `url()`, hidden elements, attribute-selector + `url()` exfiltration patterns |

Without an extension, the language comes from the shebang, then content heuristics plus a trial parse of the top candidates.

## How it works

1. **Parse** with tree-sitter under a wall-clock timeout. Broken snippets still parse: `ERROR` regions are counted, and `name(` sequences inside them are recovered as calls. If parsing times out or most of the input is unparseable, strings are also collected by a lexical scanner.
2. **Extract** (one iterative walk): functions, classes, imports, calls, member accesses, assignments, string literals, comments, settings (`key=value`), comparisons and control flow.
3. **Resolve names**: import aliases (`import subprocess as sp`, `use std::process::{Command as Cmd}`, Go import paths, star imports), variable origins (`c = exec.Command(...)`, builder chains like `Command::new(x).arg(y)`), declared types, and fully-qualified names.
4. **Match rules**: about 500 API rules across the packs, matched on whole name segments (no regex). Each rule can mark a call as a **source** (returns untrusted data), a **sink** (dangerous if fed untrusted data), a **sanitizer**, or a standalone **flag**; rule checks look at literal arguments (e.g. `shell=True`, `sh -c`, `yaml.load` without `SafeLoader`, ECB mode).
5. **Taint**: per function, in source order, with summaries (parameter → sink, parameter → return) iterated to a fixpoint, so flows cross local calls in either order. Sanitizers clear taint; assignments in branches only add taint; loops run twice; out-parameters (`recv(fd, buf, …)`, `fmt.Scan(&x)`) and receivers (`list.append(x)`) carry it. Framework parameters (`@app.route("/<name>")`, `[HttpGet] Get(string id)`, `*http.Request`, `web::Path<T>`, `(req, res) =>` route callbacks, `message` listeners, `main(argc, argv)`) are sources.
6. **Explain**: function summaries, program kind, entry points, an execution outline from the local call graph, trust boundaries.
7. **Flag**: data-flow findings (severity scaled by where the data comes from: remote > local input > command line/environment), API flags, insecure settings, dangerous sinks with non-constant input, hardcoded credential comparisons, postMessage handlers without origin checks, Trojan Source bidi characters, and secrets.

## JSON output

`--json` prints one document in the shared cross-tool finding schema (`schema_version` "1.0", the same envelope as scansecret-core / sharesift / snmp-pentest-tool), plus an `analysis` array with the full explanation per file:

```json
{
  "schema_version": "1.0",
  "tool": "codeglass",
  "tool_version": "0.1.0",
  "target": "app.py",
  "generated_at": "2026-12-02T12:00:00Z",
  "findings": [
    {"target": "app.py:14", "finding_type": "taint-command", "severity": "critical", "evidence": "...",
     "timestamp": "...", "description": "...", "recommendation": "...",
     "metadata": {"title": "...", "category": "command", "file": "app.py", "line": 14, "confidence": 0.81,
                  "source_kind": "http", "path": [{"label": "...", "line": 26}]}}
  ],
  "analysis": [{"language": "python", "summary": [], "program_kind": [], "entry_points": [], "execution_outline": [],
                "imports": [], "classes": [], "functions": [], "call_graph": {}, "behaviors": [], "data_flows": [],
                "routes": [], "web": {}, "strings": [], "comments": [], "trust_boundaries": {}, "notes": []}]
}
```

## The optional `--explain` layer

Off by default. With `--explain`, codeglass **sends the code and its offline report to Anthropic's API** and adds a prose walkthrough (`--ask "question"` to focus it, `--model` to pick the model; default `claude-opus-5-5`). It prints a warning to stderr first, reads the key only from `ANTHROPIC_API_KEY` (never from the command line), replaces every secret value the scanner found with a placeholder before sending, and refuses inputs over 400 KB instead of silently truncating them. Without `--explain`, no code path opens a network connection (a test enforces this).

## Scope, honestly

What this is: a fast, explainable first read of unfamiliar code, tuned for CTF web pages and tools. It tells you where to look and why.

What it is not:

- **Not a verifier.** Taint tracking is name-based and per file. It does not follow data through object fields across functions, collections beyond simple append, aliasing, callbacks registered elsewhere, reflection, or other files. Expect misses and some false positives; every flow carries a confidence and its full path so you can check it.
- **No type inference** beyond declared types, constructors and assignments. A method called on an untyped object is matched by name, so `x.query(s)` is treated as a possible SQL call (at reduced confidence).
- **No macro expansion, no preprocessor, no build context.** C/C++ `#define`d APIs and Rust procedural macros are opaque; `format!`/`concat!` are treated as string building.
- **Server-side templates are not analysed.** PHP, JSP, ERB, Razor and Jinja code inside HTML is reported as present; only the HTML/JS parts are analysed.
- **Minified or obfuscated code** parses fine, but explanations are only as readable as the names in it. Constant decoders (`atob("…")`, `String.fromCharCode(…)`, `Buffer.from(…, "hex")`) are evaluated; computed obfuscation is not.
- **Languages** are the ones listed above. Java, Kotlin, PHP, Ruby, Perl and shell scripts are not supported (strings and secrets are still scanned when the language is not recognised).
- **Deliberately excluded:** a catalogue of Windows API attack techniques (process injection, shellcode loaders, AMSI/ETW tampering, credential dumping) and "looks like malware family X" classification. Windows APIs that matter for understanding ordinary code (process creation, registry, services, DPAPI, P/Invoke declarations) are still explained.
- **Findings describe weaknesses and fixes.** Recommendations say how the code should be repaired; codeglass never generates attack payloads.

## Handling hostile input

The input is assumed to be adversarial:

- all tree walks are iterative with node, call, member and string caps (deeply nested input cannot exhaust the Python stack or run away in time)
- the parser runs under a wall-clock timeout with a lexical fallback
- no regular expression in the analyser can backtrack catastrophically; decoders have size and depth limits
- every piece of text from the input is stripped of control characters before it reaches a terminal; Unicode bidi controls are shown as `␣` and reported (CVE-2021-42574)
- JSON output escapes non-ASCII and control characters
- report files are created `0600` with `O_NOFOLLOW`
- directory walks never follow symlinks and skip vendored/build directories
- secrets are masked in every part of the report unless `--reveal` is given

## Development

```
pip install -e '.[dev]'
pytest                                   # unit, golden, CLI, LLM (mocked) and adversarial/fuzz tests
UPDATE_GOLDEN=1 pytest tests/test_golden.py   # regenerate golden files after an intentional change; review the diff
```

`tests/samples/` holds one deliberately vulnerable sample per language. Every credential in them is fake and exists only to exercise the detectors.

Adding a language: a `LangSpec` subclass in `src/codeglass/langs/` (node types and a few hooks) plus a rule pack in `src/codeglass/rules/`.

## License

MIT
