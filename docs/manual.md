# Manual

## Synopsis

```
codeglass [options] [PATH ...]
```

Each `PATH` is a file, a directory, or `-` for stdin. With no paths, codeglass reads stdin when it is not a terminal; on a terminal with no paths it prints usage and exits 2. Several paths produce one report per file, separated by a rule line.

```
codeglass app.py                         # explain one file, full depth: every section, annotated source, no display limits
codeglass src/                           # walk a directory (skips symlinks, node_modules, vendor, build dirs)
curl -s http://example.com/ | codeglass -   # stdin; language detected from content
codeglass -l rust snippet.txt            # force the language
codeglass --no-annotate exploit.c        # drop the annotated source listing
codeglass --brief app.py                 # per-section display limits for a shorter read
codeglass -s security,flows app.js       # only some sections
codeglass --min-severity medium app.go   # hide low/info findings
codeglass --json -o report.json page.html
codeglass --reveal config.py             # show secret values / compared literals unmasked
codeglass --list-languages
codeglass --list-rules go
codeglass -V
```

## Options

| Option | Default | Meaning |
|---|---|---|
| `paths` | stdin if piped | Files or directories to analyse; `-` reads stdin. Stdin input is reported as `<stdin>`. |
| `-l`, `--lang LANG` | detect | Force the language. Accepts any id from `--list-languages` (python, javascript, typescript, tsx, php, ruby, bash, c, cpp, csharp, go, rust, html, css) or an alias: py, python3, js, node, jsx, ts, rb, c++, cxx, cs, c#, dotnet, golang, rs, sh, shell, zsh, htm, web, php5, php7. Applies to every input. |
| `--json` | off | Print the JSON report instead of text (see [How it works](how-it-works.md#json-output)). |
| `-o`, `--output FILE` | stdout | Write the report to FILE, created `0600`, refusing to follow a symlink at that path. Colour is off when writing to a file. A "report written" notice goes to stderr. |
| `--no-annotate` | annotate on | Omit the source listing with notes under each line (the listing prints the input verbatim, cleaned of control characters). `-a/--annotate` is a hidden no-op kept for compatibility. |
| `-s`, `--sections LIST` | all | Comma list of sections to print: `summary`, `entry`, `structure`, `behaviour`, `flows`, `web`, `strings`, `security`, `notes`, `explain`. Aliases: behavior, behaviors, behaviours, entries, outline, findings (= security), flow, string, llm (= explain). An unknown name exits 2. Text output only; `--json` always includes everything. |
| `--min-severity LEVEL` | `info` | Hide findings below LEVEL. Levels, highest first: `critical`, `high`, `medium`, `low`, `info`. |
| `--fail-on LEVEL` | off | Exit with status 3 if any finding is at or above LEVEL (same levels). Checked against all findings, regardless of `--min-severity`. |
| `--reveal` | off | Do not mask detected secrets or compared literals. |
| `--no-scansecret` | off | Use only the built-in secret rules even if scansecret-core is installed. |
| `--no-color` | colour on a TTY | Disable ANSI colours. |
| `--brief` | off | Apply per-section display limits. By default everything is shown. `-v/--verbose` is a hidden no-op (default on). |
| `--max-bytes N` | 5242880 (5 MiB) | Analyse at most N bytes per file; the rest is ignored. |
| `--timeout SECONDS` | 10 | Parser timeout per unit. On timeout, strings are still collected by a lexical scanner. |
| `--max-files N` | 500 | Stop a directory walk after N files and report it on stderr. |
| `--list-languages` | | Print supported languages, extensions and whether the grammar is installed, then exit 0. |
| `--list-rules [LANG]` | all | Print the API, member and setting rules (id, category, patterns, sink/source/flag/sanitizer tags), optionally for one language (aliases accepted; unknown name exits with an error). Without LANG it lists python, javascript, c, csharp, go and rust only; pass `php`, `ruby` or `bash` explicitly to see those packs. `html` and `css` have no rules. Exits 0. |
| `-V`, `--version` | | Print `codeglass <version>` and exit. |

`--max-bytes`, `--timeout` and `--max-files` must be positive, otherwise exit 2.

### Optional LLM layer

Off by default. These are the only options that send anything off the machine.

| Option | Default | Meaning |
|---|---|---|
| `--explain` | off | Also send the code and the offline report to Anthropic's API and add a prose walkthrough (the `explain` section). Prints a warning to stderr first. Needs `ANTHROPIC_API_KEY` and the `llm` extra. Detected secret values are replaced with placeholders before sending; inputs over 400 KB are refused rather than truncated. If the call fails, the error goes to stderr and the offline report is still printed. |
| `--ask QUESTION` | none | With `--explain`: focus the walkthrough on a specific question. |
| `--model ID` | `claude-opus-5-5` | With `--explain`: model id. |

`--ask` or `--model` without `--explain` exits 2.

## Sections

| Section | Contents |
|---|---|
| `summary` | program kind, size, what it does, routes, flow count |
| `entry` | entry points and the execution outline from the local call graph |
| `structure` | imports, types, functions, call graph |
| `behaviour` | what each function does, by category, with line numbers |
| `flows` | untrusted input to sensitive operation, with confidence and the full path |
| `web` | routes, forms, hidden inputs, requests, handlers, DOM sinks, CSS |
| `strings` | decoded strings (base64, hex, percent-encoding, char codes, JWTs), flag-format strings, comments |
| `security` | findings with severity and a fix |
| `notes` | parse and analysis notes (parse errors, timeouts, truncation) |
| `explain` | the `--explain` prose, when requested |

## Environment variables

| Variable | Effect |
|---|---|
| `ANTHROPIC_API_KEY` | API key for `--explain`; read only from the environment, never from the command line |
| `NO_COLOR` | any non-empty value disables colour |
| `FORCE_COLOR` | any non-empty value forces colour when stdout is not a terminal (`NO_COLOR` and `--no-color` win; colour is always off with `-o`) |

There are no config files. The secret engine is chosen by whether scansecret-core is installed (the `secrets` extra); `--no-scansecret` overrides that.

## Directory walks

- symlinked files and directories are not followed (a symlink given explicitly on the command line is)
- directories named `.git`, `.hg`, `.svn`, `node_modules`, `vendor`, `venv`, `.venv`, `__pycache__`, `dist`, `build`, `target`, `.tox`, `.mypy_cache`, `.pytest_cache`, `bower_components`, `Pods`, `.idea`, `.vscode`, `bin`, `obj`, and any directory starting with `.`, are skipped
- only files with a known extension are analysed; `.min.js`, `.map` and `.bundle.js` are skipped
- files and directories are visited in sorted order; the walk stops after `--max-files` files
- an unreadable path or non-regular file (FIFO, device) is reported on stderr and skipped; it never blocks the run

## Output

Text is the default: one report per file with the selected sections, severity-coloured on a terminal. `--json` prints a single document for all inputs (`target` is the comma-joined paths, or "N paths" for more than five); see [JSON output](how-it-works.md#json-output). Findings use the severities `critical`, `high`, `medium`, `low`, `info`, and each carries a description and a fix recommendation. Errors and notices go to stderr as `codeglass: ...`.

## Exit status

| Code | Meaning |
|---|---|
| 0 | at least one input was analysed (also for `--list-*`, `--version`, a broken pipe, and a failed `--explain` call) |
| 1 | nothing could be analysed (missing or unreadable inputs), or the `-o` file could not be written |
| 2 | bad arguments: no input on a terminal, non-positive limits, unknown section, `--ask`/`--model` without `--explain`, or a usage error |
| 3 | `--fail-on` threshold reached |

## Languages

| Language | Extensions | Notes |
|---|---|---|
| Python | .py .pyw .pyi | Flask, FastAPI, Django, aiohttp/Starlette routes; 104 API rules |
| JavaScript | .js .mjs .cjs .jsx | Node (Express, Koa, Fastify, NestJS), browser DOM, Electron; 82 API rules |
| TypeScript / TSX | .ts .mts .cts .tsx | shares the JavaScript rule pack; NestJS decorators, JSX props |
| PHP | .php .phtml .php5 .inc ... | superglobals as sources, LFI/RFI, command injection, SQLi, object injection (unserialize), XXE, upload and `../` filter checks, type juggling; 53 API rules |
| Ruby | .rb .erb .rake | params/cookies/request/session as sources, command injection (system/exec/backticks/Open3), eval, send/public_send reflection, ERB SSTI, Marshal and unsafe YAML/Oj deserialization, ActiveRecord SQLi, path traversal, SSRF; 16 API rules |
| Shell (bash/sh) | .sh .bash .zsh .ksh | reads it as the thing a privileged user runs: eval/source, `curl | sh`, tar/chown wildcard injection, unquoted `[[ == ]]` globbing, SUID/world-writable chmod, PATH-hijack, credentials on argv; 19 API rules |
| C / C++ | .c .h / .cpp .cc .cxx .hpp ... | libc/POSIX, OpenSSL, C++ streams/filesystem; 68 API rules |
| C# | .cs .csx | ASP.NET Core attributes and conventions, ADO.NET/EF/Dapper, formatters; 63 API rules |
| Go | .go | net/http, gin, echo, fiber, chi/mux; 70 API rules |
| Rust | .rs | std, actix-web, axum, rocket, reqwest, sqlx/diesel, libc; 106 API rules |
| HTML | .html .htm .vue .aspx .cshtml .jsp .ejs ... | forms, hidden inputs, scripts, inline handlers, `javascript:` URLs, comments; every `<script>`, `on*=` handler and `javascript:` URL is analysed as JS with real line numbers |
| CSS | .css | `@import`, `url()`, hidden elements, attribute-selector + `url()` exfiltration patterns |

Without an extension, the language comes from the shebang, then content heuristics plus a trial parse of the top candidates.
