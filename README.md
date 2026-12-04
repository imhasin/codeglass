# codeglass

Offline code explainer for CTFs. Point it at a page's source or a tool's code and it tells you what the program is, where execution starts, where untrusted input enters and whether it reaches something dangerous, with line numbers and a fix for every flag. Nothing leaves the machine unless `--explain` is passed.

**Docs: https://imhasin.github.io/codeglass/** · [Changelog](CHANGELOG.md)

## Install

```
pipx install git+https://github.com/imhasin/codeglass
```

With the optional extras (the shared scansecret-core secret engine, and the SDK for `--explain`):

```
pipx install "codeglass[secrets,llm] @ git+https://github.com/imhasin/codeglass"
```

Python 3.10+. Grammars come from the official `tree-sitter-<lang>` wheels, so parsing never downloads anything. `pipx upgrade codeglass` / `pipx uninstall codeglass` to update or remove.

## Usage

Point `codeglass` at a file, a directory or stdin (`-`). It prints a report with line numbers: what the code is, where it starts, where untrusted input flows, and security flags with a fix. Output is full depth by default.

| Flag | What it does |
|---|---|
| `-l`, `--lang LANG` | Force the language instead of detecting it |
| `-s`, `--sections LIST` | Only print these sections (`summary,entry,structure,behaviour,flows,web,strings,security,notes,explain`) |
| `--brief` | Apply per-section display limits for a shorter read |
| `--no-annotate` | Drop the annotated source listing |
| `--min-severity LEVEL` | Hide findings below `critical`, `high`, `medium`, `low` or `info` |
| `--fail-on LEVEL` | Exit with status 3 if any finding is at or above LEVEL |
| `--json` | Print the JSON report (shared finding schema) |
| `-o`, `--output FILE` | Write the report to FILE (mode 0600) instead of stdout |
| `--reveal` | Show detected secret values unmasked |
| `--list-languages`, `--list-rules [LANG]` | List supported languages / API rules and exit |
| `--explain`, `--ask Q` | Optional: send the code to Anthropic's API for a prose walkthrough (off by default) |

```
codeglass app.py                         # explain one file
codeglass src/                           # walk a directory
curl -s http://example.com/ | codeglass -   # explain a page from stdin
codeglass -s security,flows app.js       # only data flows and findings
codeglass --min-severity high --fail-on high src/   # gate a script on findings
codeglass --json -o report.json page.html           # JSON report to a file
```

Every flag, section, exit code and the JSON fields are in the [manual](https://imhasin.github.io/codeglass/manual/).

## How it works

codeglass parses each file with tree-sitter under a timeout (broken snippets still parse, with a lexical fallback), resolves imports and aliases, and matches about 580 API rules that mark calls as sources, sinks, sanitizers or standalone flags. A per-function taint pass with call summaries follows untrusted data from framework parameters, request objects, argv and the like into sinks across local calls. On top of that it builds the explanation (program kind, entry points, structure, call graph, what each function does), the web surface (routes, forms, handlers, DOM sinks, CSS), decoded strings and comments, and security flags kept apart from the explanation. Output is a text report, by default at full depth with an annotated source listing, or JSON in the shared cross-tool finding schema. Supported: Python, JavaScript, TypeScript/TSX, PHP, Ruby, Shell (bash/sh), C, C++, C#, Go, Rust, HTML and CSS.

## Why it exists

Semgrep, CodeQL and Bandit are built for repositories: they want a project, a build or a ruleset, and they report findings rather than explain code. Pasting code into a chat model explains it, but sends it off the box and is not repeatable. In a CTF the input is usually a single file or a scraped page, often broken or minified, and the question is "what does this do and where do I look" as much as "is it vulnerable". codeglass answers both offline, from one command, with every data flow shown as a path you can check by hand, and it treats the input as hostile so a booby-trapped sample cannot hang or escape the terminal.

## Documentation

The [docs site](https://imhasin.github.io/codeglass/) has the [manual](https://imhasin.github.io/codeglass/manual/) (every option, sections, exit codes, languages), [how it works](https://imhasin.github.io/codeglass/how-it-works/) (pipeline, JSON output, `--explain`), [scope and safety](https://imhasin.github.io/codeglass/scope/) and [development](https://imhasin.github.io/codeglass/development/) notes. Sources are in [`docs/`](docs/).

## License

MIT
